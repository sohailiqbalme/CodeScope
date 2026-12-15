/** Maps file states and station progress from LiveScanScreen to Three.js objects. Selection callbacks return file or station keys. */
import { useEffect, useRef } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import type { JobTool, LiveFile, ProgressStage } from '../../api';
import type { LiveCounts } from '../../live';

/** The six stations of the live pipeline, in scan order. Colours are
 *  the station identity colours used for the structures, glow rings
 *  and labels (the particle colours are per-file state, not stations). */
export interface StationInfo {
  key: string;
  label: string;
  color: string;
  description: string;
}

export const STATIONS: StationInfo[] = [
  {
    key: 'discovery',
    label: 'Project Discovery',
    color: '#22d3ee',
    description: 'Finds every file in the project and queues it for analysis.',
  },
  {
    key: 'lexical',
    label: 'Lexical Analysis',
    color: '#3b82f6',
    description: 'Reads each file into tokens — the raw words of the code.',
  },
  {
    key: 'ast',
    label: 'Syntax & AST',
    color: '#a855f7',
    description: 'Parses tokens into a syntax tree — the structure of the code.',
  },
  {
    key: 'semantic',
    label: 'Semantic & Symbol Table',
    color: '#22c55e',
    description: 'Resolves names, calls and imports across files.',
  },
  {
    key: 'tools',
    label: 'Security & Code Quality',
    color: '#f59e0b',
    description:
      'Runs the external checkers: Semgrep, Trivy, Gitleaks, OSV, Ruff, Biome, Lizard and jscpd.',
  },
  {
    key: 'normalization',
    label: 'Results Normalization',
    color: '#ec4899',
    description: 'Merges, de-duplicates and sorts every finding into the final list.',
  },
];

export type CameraPreset = 'full' | 'discovery' | 'compiler' | 'semantic' | 'security' | 'results';

export interface LiveSceneProps {
  files: LiveFile[];
  stages: ProgressStage[];
  tools: JobTool[];
  counts: LiveCounts | null;
  verificationPass: boolean;
  selectedStation: string | null;
  selectedFile: string | null;
  onSelectStation: (key: string | null) => void;
  onSelectFile: (filePath: string | null) => void;
  /** Called when a folder cluster is clicked (only used past 400 files). */
  onSelectCluster?: (folder: string) => void;
  showParticles: boolean;
  showPaths: boolean;
  showLabels: boolean;
  showCompleted: boolean;
  showFailed: boolean;
  lowPower: boolean;
  cameraPreset: CameraPreset;
}

/* ------------------------------------------------------------------ */
/* Geometry helpers                                                    */
/* ------------------------------------------------------------------ */

/** Station positions: a gentle arc, x from -15 to +15. */
const STATION_POSITIONS: THREE.Vector3[] = STATIONS.map((_, i) => {
  const x = -15 + i * 6;
  const z = -3.2 * Math.sin((Math.PI * i) / 5);
  return new THREE.Vector3(x, 0, z);
});

/** Per-file pipeline stages, in order (the tools + normalization
 *  stages are whole-project, so files carry no stage_status for them). */
const PER_FILE_STAGES = ['discovery', 'lexical', 'ast', 'semantic'] as const;

const CAMERA_PRESETS: Record<CameraPreset, { pos: [number, number, number]; target: [number, number, number] }> = {
  full: { pos: [0, 15, 30], target: [0, 0, -1] },
  discovery: { pos: [-15, 7, 13], target: [-15, 1, 0] },
  compiler: { pos: [-6, 7, 14], target: [-6, 1, -2] },
  semantic: { pos: [3, 7, 13], target: [3, 1, -2] },
  security: { pos: [9, 7, 13], target: [9, 1, -2] },
  results: { pos: [15, 7, 13], target: [15, 1, 0] },
};

/** Past this many files the per-file particles become one cluster
 *  sphere per top-level folder. */
const CLUSTER_THRESHOLD = 400;

const COLOR_QUEUED = '#3b82f6';
const COLOR_DISCOVERED = '#22d3ee';
const COLOR_PROCESSING = '#eab308';
const COLOR_COMPLETED = '#22c55e';
const COLOR_FAILED = '#ef4444';
const COLOR_FINDING = '#a855f7';
const COLOR_CACHED = '#2dd4bf';
const COLOR_PARTIAL = '#f59e0b';

/** Deterministic 0..1 hash of a string (stable jitter per file). */
/**
 * Derive a repeatable fraction from a path so particles keep stable positions across
 * renders.
 */
function hash01(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return ((h >>> 0) % 10000) / 10000;
}

/**
 * Group by the first project directory and keep root files in a distinct cluster.
 */
function topFolder(filePath: string): string {
  const idx = filePath.indexOf('/');
  return idx === -1 ? '(project root)' : filePath.slice(0, idx);
}

type StationStatus = 'waiting' | 'running' | 'completed' | 'failed';

/**
 * Select the visual state of a station from observed stage and tool states.
 */
function stationStatus(key: string, stages: ProgressStage[], tools: JobTool[]): StationStatus {
  if (key === 'tools') {
    const sec = stages.find((s) => s.key === 'security');
    const qual = stages.find((s) => s.key === 'quality');
    const toolFailed = tools.some((t) => t.status === 'error' || t.status === 'timeout');
    if (sec?.status === 'failed' || qual?.status === 'failed' || toolFailed) return 'failed';
    if (sec?.status === 'completed' && qual?.status === 'completed') return 'completed';
    if (
      sec?.status === 'running' ||
      qual?.status === 'running' ||
      tools.some((t) => t.status === 'running')
    ) {
      return 'running';
    }
    return 'waiting';
  }
  return stages.find((s) => s.key === key)?.status ?? 'waiting';
}

/** Where a file's particle sits on the arc (arc parameter 0..5):
 *  furthest completed per-file stage, halfway toward a running stage,
 *  at its failed stage when it failed, at the hub (5) when completed,
 *  drifting toward the hub while the scan runs and it bears findings. */
/**
 * Project completed and active stages onto the path and retain the failure flag for styling.
 */
function fileArcPosition(file: LiveFile, scanRunning: boolean): { t: number; failed: boolean } {
  const ss = file.stage_status ?? {};
  let furthest = -1;
  let running = -1;
  let failed = -1;
  for (let i = 0; i < PER_FILE_STAGES.length; i++) {
    const s = ss[PER_FILE_STAGES[i]];
    if (s === 'completed') furthest = i;
    else if (s === 'running') running = i;
    else if (s === 'failed') failed = i;
  }
  if (failed >= 0) return { t: failed, failed: true };
  if (file.status === 'completed') return { t: 5, failed: false };
  let t = furthest;
  if (running >= 0) t = Math.max(furthest, running) - 0.5;
  if (t < 0) t = 0;
  if (scanRunning && file.findings_count > 0) t += (5 - t) * 0.65;
  return { t, failed: false };
}

/**
 * Check both the overall state and individual stages so partial parse failures stay visible.
 */
function fileIsFailed(file: LiveFile): boolean {
  if (file.status === 'failed') return true;
  return Object.values(file.stage_status ?? {}).some((s) => s === 'failed');
}

/** Particle colour by file state. Cached (teal) and
 *  partially-revalidated (amber) are distinct from plain completed
 *  (green); finding-bearing is purple only while the scan runs. */
/**
 * Choose the particle color from file status, cache reuse and finding evidence.
 */
function fileColorHex(file: LiveFile, scanRunning: boolean): string {
  if (fileIsFailed(file)) return COLOR_FAILED;
  if (file.cache_state === 'reused_from_cache') return COLOR_CACHED;
  if (file.cache_state === 'partially_revalidated') return COLOR_PARTIAL;
  if (scanRunning && file.findings_count > 0) return COLOR_FINDING;
  if (file.status === 'completed') return COLOR_COMPLETED;
  if (file.status === 'processing') return COLOR_PROCESSING;
  if (file.status === 'discovered') return COLOR_DISCOVERED;
  return COLOR_QUEUED;
}

/** Files counted on a station's label: furthest completed per-file
 *  stage for the four compiler stations, files in the tools phase for
 *  the tools station, completed files at the normalization hub. */
/**
 * Count files associated with this station using their recorded per-stage state.
 */
function stationFileCount(key: string, files: LiveFile[]): number {
  if (key === 'normalization') {
    return files.filter((f) => f.status === 'completed').length;
  }
  if (key === 'tools') {
    return files.filter((f) => {
      const ss = f.stage_status ?? {};
      return ss.semantic === 'completed' && f.status === 'processing';
    }).length;
  }
  const idx = PER_FILE_STAGES.indexOf(key as (typeof PER_FILE_STAGES)[number]);
  if (idx === -1) return 0;
  return files.filter((f) => {
    if (f.status === 'completed') return false;
    const ss = f.stage_status ?? {};
    let furthest = -1;
    for (let i = 0; i < PER_FILE_STAGES.length; i++) {
      if (ss[PER_FILE_STAGES[i]] === 'completed') furthest = i;
    }
    return furthest === idx;
  }).length;
}

/** Interpolated point on the station arc for a float arc parameter. */
/**
 * Write the interpolated path position into a reusable vector to avoid per-frame allocation.
 */
function arcPoint(t: number, out: THREE.Vector3): THREE.Vector3 {
  const clamped = Math.max(0, Math.min(5, t));
  const i = Math.min(4, Math.floor(clamped));
  const f = clamped - i;
  const a = STATION_POSITIONS[i];
  const b = STATION_POSITIONS[i + 1];
  out.set(a.x + (b.x - a.x) * f, 0, a.z + (b.z - a.z) * f);
  return out;
}

/* ------------------------------------------------------------------ */
/* Canvas labels                                                       */
/* ------------------------------------------------------------------ */

/**
 * Trace the rounded label background on the supplied canvas context before painting.
 */
function roundRectPath(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number,
): void {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.arcTo(x + w, y, x + w, y + h, r);
  ctx.arcTo(x + w, y + h, x, y + h, r);
  ctx.arcTo(x, y + h, x, y, r);
  ctx.arcTo(x, y, x + w, y, r);
  ctx.closePath();
}

/**
 * Paint station status and counts into the canvas used by the scene texture.
 */
function drawLabel(
  canvas: HTMLCanvasElement,
  title: string,
  subline: string,
  accent: string,
): void {
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  roundRectPath(ctx, 4, 6, canvas.width - 8, canvas.height - 12, 14);
  ctx.fillStyle = 'rgba(7, 9, 13, 0.78)';
  ctx.fill();
  ctx.strokeStyle = accent;
  ctx.globalAlpha = 0.9;
  ctx.lineWidth = 3;
  ctx.stroke();
  ctx.globalAlpha = 1;
  ctx.textBaseline = 'middle';
  ctx.fillStyle = '#eef2f7';
  ctx.font = '700 44px system-ui, sans-serif';
  ctx.fillText(title, 26, 56, canvas.width - 52);
  ctx.fillStyle = accent;
  ctx.font = '500 36px system-ui, sans-serif';
  ctx.fillText(subline, 26, 114, canvas.width - 52);
}

/**
 * Create a canvas-backed label texture owned by the scene until teardown.
 */
function makeLabelTexture(
  title: string,
  subline: string,
  accent: string,
): { canvas: HTMLCanvasElement; texture: THREE.CanvasTexture; sprite: THREE.Sprite } {
  const canvas = document.createElement('canvas');
  canvas.width = 560;
  canvas.height = 160;
  drawLabel(canvas, title, subline, accent);
  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  const sprite = new THREE.Sprite(
    new THREE.SpriteMaterial({ map: texture, transparent: true, depthWrite: false }),
  );
  sprite.scale.set(5.4, 1.54, 1);
  return { canvas, texture, sprite };
}

/* ------------------------------------------------------------------ */
/* Station structures                                                  */
/* ------------------------------------------------------------------ */

/**
 * Create a lit station material with configurable glow for the current display state.
 */
function stdMat(color: string, emissiveIntensity = 0.35): THREE.MeshStandardMaterial {
  return new THREE.MeshStandardMaterial({
    color,
    emissive: color,
    emissiveIntensity,
    roughness: 0.5,
    metalness: 0.2,
  });
}

/**
 * Produce a shared visual base for the pipeline stations.
 */
function baseDisc(): THREE.Mesh {
  const disc = new THREE.Mesh(
    new THREE.CylinderGeometry(2.4, 2.6, 0.16, 40),
    new THREE.MeshStandardMaterial({ color: '#0d1117', roughness: 0.9, metalness: 0.1 }),
  );
  disc.position.y = 0.08;
  return disc;
}

/** Invisible-but-raycastable hit volume for a station. */
/**
 * Provide a generous picking target and preserve its station key for raycasting.
 */
function hitVolume(stationKey: string): THREE.Mesh {
  const hit = new THREE.Mesh(
    new THREE.CylinderGeometry(2.9, 2.9, 5.5, 12),
    new THREE.MeshBasicMaterial({ transparent: true, opacity: 0, depthWrite: false }),
  );
  hit.position.y = 2.4;
  hit.userData.stationKey = stationKey;
  return hit;
}

/**
 * Assemble the station meshes and return the group with any animated hub element.
 */
function buildStationGroup(station: StationInfo): { group: THREE.Group; hubOrbiter: THREE.Mesh | null } {
  const group = new THREE.Group();
  const color = station.color;
  const pos = STATION_POSITIONS[STATIONS.indexOf(station)];
  group.position.copy(pos);
  group.add(baseDisc());
  group.add(hitVolume(station.key));

  let hubOrbiter: THREE.Mesh | null = null;

  switch (station.key) {
    case 'discovery': {
      // Portal ring, standing upright.
      const ring = new THREE.Mesh(new THREE.TorusGeometry(1.7, 0.16, 14, 48), stdMat(color, 0.55));
      ring.position.y = 2.0;
      group.add(ring);
      const inner = new THREE.Mesh(new THREE.TorusGeometry(1.1, 0.08, 10, 40), stdMat(color, 0.3));
      inner.position.y = 2.0;
      group.add(inner);
      break;
    }
    case 'lexical': {
      // Tunnel arches receding along z.
      for (let i = -1; i <= 1; i++) {
        const arch = new THREE.Mesh(
          new THREE.TorusGeometry(1.15, 0.1, 8, 24, Math.PI),
          stdMat(color, 0.45),
        );
        arch.position.set(0, 0.2, i * 1.25);
        group.add(arch);
      }
      break;
    }
    case 'ast': {
      // Branching tree: trunk, branches, leaf nodes.
      const trunk = new THREE.Mesh(new THREE.CylinderGeometry(0.09, 0.13, 1.7, 8), stdMat(color, 0.3));
      trunk.position.y = 1.0;
      group.add(trunk);
      const branches: Array<{ x: number; y: number; z: number; rz: number; len: number }> = [
        { x: -0.55, y: 1.9, z: 0, rz: 0.7, len: 1.3 },
        { x: 0.55, y: 1.9, z: 0, rz: -0.7, len: 1.3 },
        { x: 0, y: 2.2, z: -0.55, rz: 0, len: 1.2 },
        { x: 0, y: 2.2, z: 0.55, rz: 0, len: 1.2 },
      ];
      for (const b of branches) {
        const branch = new THREE.Mesh(new THREE.CylinderGeometry(0.05, 0.07, b.len, 8), stdMat(color, 0.3));
        branch.position.set(b.x, b.y, b.z);
        branch.rotation.z = b.rz;
        branch.rotation.x = b.z !== 0 ? (b.z > 0 ? -0.7 : 0.7) : 0;
        group.add(branch);
        const leaf = new THREE.Mesh(new THREE.SphereGeometry(0.22, 16, 12), stdMat(color, 0.6));
        leaf.position.set(b.x * 1.9, b.y + 0.55, b.z * 1.9);
        group.add(leaf);
      }
      const top = new THREE.Mesh(new THREE.SphereGeometry(0.24, 16, 12), stdMat(color, 0.6));
      top.position.y = 3.0;
      group.add(top);
      break;
    }
    case 'semantic': {
      // Node network: spheres joined by lines.
      const nodes: Array<[number, number, number]> = [
        [-0.9, 1.0, -0.6],
        [0.9, 1.3, -0.5],
        [0, 2.2, 0.3],
        [-0.6, 2.6, 0.8],
        [0.8, 0.7, 0.7],
        [0.2, 1.6, -1.0],
      ];
      const points: THREE.Vector3[] = [];
      for (const [x, y, z] of nodes) {
        const node = new THREE.Mesh(new THREE.SphereGeometry(0.22, 16, 12), stdMat(color, 0.6));
        node.position.set(x, y, z);
        group.add(node);
        points.push(new THREE.Vector3(x, y, z));
      }
      const pairs: Array<[number, number]> = [
        [0, 2],
        [1, 2],
        [2, 3],
        [0, 4],
        [1, 5],
        [2, 5],
        [3, 1],
      ];
      const linePositions: number[] = [];
      for (const [a, b] of pairs) {
        linePositions.push(points[a].x, points[a].y, points[a].z, points[b].x, points[b].y, points[b].z);
      }
      const lineGeo = new THREE.BufferGeometry();
      lineGeo.setAttribute('position', new THREE.Float32BufferAttribute(linePositions, 3));
      group.add(
        new THREE.LineSegments(
          lineGeo,
          new THREE.LineBasicMaterial({ color, transparent: true, opacity: 0.7 }),
        ),
      );
      break;
    }
    case 'tools': {
      // Two grouped tool blocks.
      /**
       * Build one station detail mesh in local coordinates.
       */
      const block = (cx: number, shade: string, heights: number[]): void => {
        heights.forEach((h, i) => {
          const box = new THREE.Mesh(new THREE.BoxGeometry(0.7, h, 0.7), stdMat(shade, 0.4));
          box.position.set(cx + (i % 2) * 0.85 - 0.42, h / 2 + 0.16, Math.floor(i / 2) * 0.85 - 0.42);
          group.add(box);
        });
      };
      block(-1.05, color, [1.1, 1.7, 0.9, 1.4]);
      block(1.05, '#fbbf24', [1.5, 0.8, 1.2, 1.0]);
      break;
    }
    case 'normalization': {
      // Central hub: concentric flat rings + one orbiter on the outer ring.
      const radii = [1.2, 1.8, 2.4];
      radii.forEach((r, i) => {
        const ring = new THREE.Mesh(new THREE.TorusGeometry(r, 0.07, 8, 48), stdMat(color, 0.5));
        ring.rotation.x = -Math.PI / 2;
        ring.position.y = 0.35 + i * 0.3;
        group.add(ring);
      });
      const core = new THREE.Mesh(new THREE.SphereGeometry(0.5, 20, 14), stdMat(color, 0.7));
      core.position.y = 0.9;
      group.add(core);
      hubOrbiter = new THREE.Mesh(new THREE.SphereGeometry(0.18, 12, 10), stdMat('#ffffff', 0.8));
      hubOrbiter.position.set(2.4, 0.95, 0);
      group.add(hubOrbiter);
      break;
    }
    default:
      break;
  }

  return { group, hubOrbiter };
}

/* ------------------------------------------------------------------ */
/* Scene state                                                         */
/* ------------------------------------------------------------------ */

interface ParticleSim {
  count: number;
  clustered: boolean;
  paths: string[];
  cur: Float32Array;
  target: Float32Array;
  phase: Float32Array;
  baseScale: Float32Array;
}

interface SceneRefs {
  renderer: THREE.WebGLRenderer;
  scene: THREE.Scene;
  camera: THREE.PerspectiveCamera;
  controls: OrbitControls;
  container: HTMLDivElement;
  glowMats: THREE.MeshBasicMaterial[];
  pathMesh: THREE.Mesh;
  selectionRing: THREE.Mesh;
  hubOrbiter: THREE.Mesh | null;
  hubAngle: number;
  labelSprites: THREE.Sprite[];
  labelCanvases: HTMLCanvasElement[];
  labelTextures: THREE.CanvasTexture[];
  labelLastText: string[];
  particleGeo: THREE.OctahedronGeometry;
  particleMat: THREE.MeshBasicMaterial;
  particleMesh: THREE.InstancedMesh | null;
  particleCapacity: number;
  clusterGroup: THREE.Group;
  clusterMeshes: THREE.Mesh[];
  clusterSprites: THREE.Sprite[];
  stationHitMeshes: THREE.Mesh[];
  statuses: StationStatus[];
  desiredCamPos: THREE.Vector3 | null;
  desiredTarget: THREE.Vector3 | null;
  rafId: number;
  clock: THREE.Clock;
  disposed: boolean;
  sim: ParticleSim;
}

/**
 * Release graphics resources owned by a material when its scene is replaced.
 */
function disposeMaterial(m: THREE.Material): void {
  const withMap = m as THREE.SpriteMaterial;
  if (withMap.map) withMap.map.dispose();
  m.dispose();
}

/**
 * Traverse the detached object tree and release geometry and material resources.
 */
function disposeObject(obj: THREE.Object3D): void {
  obj.traverse((child) => {
    const mesh = child as THREE.Mesh;
    if (mesh.geometry) mesh.geometry.dispose();
    const mat = mesh.material as THREE.Material | THREE.Material[] | undefined;
    if (Array.isArray(mat)) mat.forEach(disposeMaterial);
    else if (mat) disposeMaterial(mat);
  });
}

const tmpObj = new THREE.Object3D();
const tmpVec = new THREE.Vector3();
const tmpColor = new THREE.Color();
const tmpGreen = new THREE.Color(COLOR_COMPLETED);
const tmpRed = new THREE.Color(COLOR_FAILED);

/* ------------------------------------------------------------------ */
/* Component                                                           */
/* ------------------------------------------------------------------ */

/**
 * Maps file states and station progress from LiveScanScreen to Three.js objects. Selection
 * callbacks return file or station keys.
 */
export default function LiveScene(props: LiveSceneProps) {
  const {
    files,
    stages,
    tools,
    counts,
    selectedFile,
    showParticles,
    showPaths,
    showLabels,
    showCompleted,
    showFailed,
    lowPower,
    cameraPreset,
  } = props;
  // selectedStation / onSelectStation / onSelectFile / onSelectCluster are
  // read through propsRef inside the animation loop and picking handlers,
  // so they are intentionally not destructured here.

  const containerRef = useRef<HTMLDivElement | null>(null);
  const sceneRef = useRef<SceneRefs | null>(null);
  const propsRef = useRef(props);
  // Latest values the animation loop needs, without re-creating it.
  const loopStateRef = useRef({
    lowPower,
    selectedFile,
    verificationPass: props.verificationPass,
  });

  // Keep the latest props in refs (the scene loop reads them, and the
  // picking handlers close over the mount-time effect).
  useEffect(() => {
    propsRef.current = props;
    loopStateRef.current = { lowPower, selectedFile, verificationPass: props.verificationPass };
  });

  /* ---- Scene setup (mount once) ---- */
  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const renderer = new THREE.WebGLRenderer({ antialias: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    renderer.setSize(container.clientWidth, container.clientHeight);
    renderer.domElement.style.display = 'block';
    renderer.domElement.setAttribute('aria-label', 'Live 3D scan view');
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color('#07090d');
    scene.fog = new THREE.Fog('#07090d', 42, 95);

    const camera = new THREE.PerspectiveCamera(
      55,
      container.clientWidth / Math.max(1, container.clientHeight),
      0.1,
      200,
    );
    camera.position.set(0, 15, 30);

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.08;
    controls.minDistance = 4;
    controls.maxDistance = 65;
    controls.maxPolarAngle = Math.PI * 0.495;
    controls.target.set(0, 0, -1);

    scene.add(new THREE.AmbientLight(0xffffff, 0.75));
    const dir = new THREE.DirectionalLight(0xffffff, 1.4);
    dir.position.set(6, 12, 8);
    scene.add(dir);
    const point = new THREE.PointLight(0x3b82f6, 40, 55, 1.6);
    point.position.set(0, 7, 0);
    scene.add(point);

    // Ground + grid.
    const ground = new THREE.Mesh(
      new THREE.CircleGeometry(28, 48),
      new THREE.MeshStandardMaterial({ color: '#0a0f16', roughness: 1, metalness: 0 }),
    );
    ground.rotation.x = -Math.PI / 2;
    scene.add(ground);
    const grid = new THREE.GridHelper(56, 28, 0x1c2430, 0x141b26);
    grid.position.y = 0.01;
    (grid.material as THREE.Material).transparent = true;
    (grid.material as THREE.Material).opacity = 0.5;
    scene.add(grid);

    // Starfield background.
    const starCount = 700;
    const starPositions = new Float32Array(starCount * 3);
    for (let i = 0; i < starCount; i++) {
      const theta = Math.random() * Math.PI * 2;
      const phi = Math.acos(2 * Math.random() - 1);
      const r = 55 + Math.random() * 30;
      starPositions[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      starPositions[i * 3 + 1] = Math.abs(r * Math.cos(phi)) * 0.6 + 2;
      starPositions[i * 3 + 2] = r * Math.sin(phi) * Math.sin(theta);
    }
    const starGeo = new THREE.BufferGeometry();
    starGeo.setAttribute('position', new THREE.BufferAttribute(starPositions, 3));
    const stars = new THREE.Points(
      starGeo,
      new THREE.PointsMaterial({ color: 0x64748b, size: 0.18, transparent: true, opacity: 0.8 }),
    );
    scene.add(stars);

    // Glowing path connecting the stations in order.
    const curve = new THREE.CatmullRomCurve3(
      STATION_POSITIONS.map((p) => new THREE.Vector3(p.x, 0.18, p.z)),
    );
    const pathMesh = new THREE.Mesh(
      new THREE.TubeGeometry(curve, 64, 0.07, 8, false),
      new THREE.MeshBasicMaterial({ color: 0x3b82f6, transparent: true, opacity: 0.55 }),
    );
    scene.add(pathMesh);

    // Stations, glow rings, labels.
    const glowMats: THREE.MeshBasicMaterial[] = [];
    const labelSprites: THREE.Sprite[] = [];
    const labelCanvases: HTMLCanvasElement[] = [];
    const labelTextures: THREE.CanvasTexture[] = [];
    const labelLastText: string[] = [];
    const stationHitMeshes: THREE.Mesh[] = [];
    let hubOrbiter: THREE.Mesh | null = null;

    STATIONS.forEach((station, stationIndex) => {
      const { group, hubOrbiter: orbiter } = buildStationGroup(station);
      if (orbiter) hubOrbiter = orbiter;
      scene.add(group);
      const hit = group.children.find(
        (c) => (c as THREE.Mesh).userData.stationKey === station.key,
      ) as THREE.Mesh | undefined;
      if (hit) stationHitMeshes.push(hit);

      const glow = new THREE.Mesh(
        new THREE.TorusGeometry(2.75, 0.09, 8, 48),
        new THREE.MeshBasicMaterial({ color: station.color, transparent: true, opacity: 0.25 }),
      );
      glow.rotation.x = -Math.PI / 2;
      glow.position.set(STATION_POSITIONS[STATIONS.indexOf(station)].x, 0.14, STATION_POSITIONS[STATIONS.indexOf(station)].z);
      scene.add(glow);
      glowMats.push(glow.material as THREE.MeshBasicMaterial);

      const { canvas, texture, sprite } = makeLabelTexture(station.label, '0 files', station.color);
      // Labels are wider than the station spacing, so alternate their
      // height — otherwise neighbouring labels overlap at the Full view.
      sprite.position.set(
        STATION_POSITIONS[STATIONS.indexOf(station)].x,
        4.7 + (stationIndex % 2) * 1.35,
        STATION_POSITIONS[STATIONS.indexOf(station)].z,
      );
      scene.add(sprite);
      labelSprites.push(sprite);
      labelCanvases.push(canvas);
      labelTextures.push(texture);
      labelLastText.push('');
    });

    // Selection ring (moves to the selected station).
    const selectionRing = new THREE.Mesh(
      new THREE.TorusGeometry(3.05, 0.1, 8, 48),
      new THREE.MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.9 }),
    );
    selectionRing.rotation.x = -Math.PI / 2;
    selectionRing.position.y = 0.16;
    selectionRing.visible = false;
    scene.add(selectionRing);

    // File particles: one InstancedMesh, capacity grows with the file list.
    const particleGeo = new THREE.OctahedronGeometry(0.32);
    const particleMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
    const initialCapacity = Math.max(16, propsRef.current.files.length);
    const particleMesh = new THREE.InstancedMesh(particleGeo, particleMat, initialCapacity);
    particleMesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage);
    particleMesh.frustumCulled = false;
    particleMesh.count = 0;
    scene.add(particleMesh);

    const clusterGroup = new THREE.Group();
    scene.add(clusterGroup);

    const refs: SceneRefs = {
      renderer,
      scene,
      camera,
      controls,
      container,
      glowMats,
      pathMesh,
      selectionRing,
      hubOrbiter,
      hubAngle: 0,
      labelSprites,
      labelCanvases,
      labelTextures,
      labelLastText,
      particleGeo,
      particleMat,
      particleMesh,
      particleCapacity: initialCapacity,
      clusterGroup,
      clusterMeshes: [],
      clusterSprites: [],
      stationHitMeshes,
      statuses: STATIONS.map(() => 'waiting' as StationStatus),
      desiredCamPos: null,
      desiredTarget: null,
      rafId: 0,
      clock: new THREE.Clock(),
      disposed: false,
      sim: { count: 0, clustered: false, paths: [], cur: new Float32Array(0), target: new Float32Array(0), phase: new Float32Array(0), baseScale: new Float32Array(0) },
    };
    sceneRef.current = refs;

    /* ---- Animation loop ---- */
    /**
     * Update camera and particle positions before scheduling the next visible frame.
     */
    const animate = (): void => {
      if (refs.disposed) return;
      refs.rafId = requestAnimationFrame(animate);
      if (document.hidden) return;
      const dt = Math.min(0.05, refs.clock.getDelta());
      const t = refs.clock.elapsedTime;
      const ls = loopStateRef.current;

      // Smooth camera preset move; user input cancels it.
      if (refs.desiredCamPos && refs.desiredTarget) {
        refs.camera.position.lerp(refs.desiredCamPos, 0.07);
        refs.controls.target.lerp(refs.desiredTarget, 0.07);
        if (refs.camera.position.distanceTo(refs.desiredCamPos) < 0.05) {
          refs.desiredCamPos = null;
          refs.desiredTarget = null;
        }
      }
      refs.controls.update();

      // Glow rings: pulse speed reflects station status.
      for (let i = 0; i < STATIONS.length; i++) {
        const status = refs.statuses[i];
        const mat = refs.glowMats[i];
        const stationColor = tmpColor.set(STATIONS[i].color);
        if (status === 'failed') {
          mat.color.copy(tmpRed);
          mat.opacity = 0.55 + 0.3 * Math.sin(t * 5);
        } else if (status === 'completed') {
          mat.color.copy(stationColor).lerp(tmpGreen, 0.55);
          mat.opacity = 0.8;
        } else if (status === 'running') {
          mat.color.copy(stationColor);
          mat.opacity = 0.45 + 0.35 * Math.sin(t * 3 + i);
        } else {
          mat.color.copy(stationColor);
          mat.opacity = 0.25;
        }
        // Verification rescan: the normalization hub pulses faster.
        if (i === 5 && ls.verificationPass && status !== 'failed') {
          mat.opacity = 0.5 + 0.4 * Math.sin(t * 6);
        }
      }

      // Hub orbiter circles the outer ring.
      if (refs.hubOrbiter) {
        refs.hubAngle += dt * 0.6;
        const hubPos = STATION_POSITIONS[5];
        refs.hubOrbiter.position.set(
          hubPos.x + Math.cos(refs.hubAngle) * 2.4,
          0.95,
          hubPos.z + Math.sin(refs.hubAngle) * 2.4,
        );
      }

      // Selection ring follows the selected station.
      const selIdx = STATIONS.findIndex((s) => s.key === propsRef.current.selectedStation);
      if (selIdx >= 0) {
        refs.selectionRing.visible = true;
        refs.selectionRing.position.x = STATION_POSITIONS[selIdx].x;
        refs.selectionRing.position.z = STATION_POSITIONS[selIdx].z;
        (refs.selectionRing.material as THREE.MeshBasicMaterial).opacity =
          0.6 + 0.3 * Math.sin(t * 2.5);
      } else {
        refs.selectionRing.visible = false;
      }

      // File particles: lerp toward targets + gentle bob.
      const sim = refs.sim;
      const mesh = refs.particleMesh;
      if (!sim.clustered && mesh && sim.count > 0) {
        const bobAmp = ls.lowPower ? 0 : 0.14;
        for (let i = 0; i < sim.count; i++) {
          const ix = i * 3;
          const k = Math.min(1, dt * 3);
          sim.cur[ix] += (sim.target[ix] - sim.cur[ix]) * k;
          sim.cur[ix + 1] += (sim.target[ix + 1] - sim.cur[ix + 1]) * k;
          sim.cur[ix + 2] += (sim.target[ix + 2] - sim.cur[ix + 2]) * k;
          const bob = bobAmp === 0 ? 0 : Math.sin(t * 1.4 + sim.phase[i]) * bobAmp;
          tmpObj.position.set(sim.cur[ix], sim.cur[ix + 1] + bob, sim.cur[ix + 2]);
          tmpObj.rotation.set(0, t * 0.4 + sim.phase[i], 0);
          let scale = sim.baseScale[i];
          if (ls.selectedFile && sim.paths[i] === ls.selectedFile) scale *= 1.7;
          tmpObj.scale.setScalar(Math.max(0.0001, scale));
          tmpObj.updateMatrix();
          mesh.setMatrixAt(i, tmpObj.matrix);
        }
        mesh.instanceMatrix.needsUpdate = true;
      }

      refs.renderer.render(refs.scene, refs.camera);
    };
    refs.rafId = requestAnimationFrame(animate);

    /* ---- Resize ---- */
    const resizeObserver = new ResizeObserver(() => {
      const w = container.clientWidth;
      const h = Math.max(1, container.clientHeight);
      refs.camera.aspect = w / h;
      refs.camera.updateProjectionMatrix();
      refs.renderer.setSize(w, h);
    });
    resizeObserver.observe(container);

    /* ---- Click picking (click, not drag) ---- */
    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();
    let downX = 0;
    let downY = 0;
    /**
     * Remember the start of a gesture so camera drags can be distinguished from clicks.
     */
    const onPointerDown = (e: PointerEvent): void => {
      downX = e.clientX;
      downY = e.clientY;
    };
    /**
     * Resolve a short pointer gesture against scene targets and notify the selection
     * callbacks.
     */
    const onPointerUp = (e: PointerEvent): void => {
      if (Math.hypot(e.clientX - downX, e.clientY - downY) > 6) return;
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, refs.camera);
      const p = propsRef.current;

      // Folder clusters first (only present past 400 files).
      if (refs.clusterMeshes.length > 0) {
        const clusterHits = raycaster.intersectObjects(refs.clusterMeshes, false);
        if (clusterHits.length > 0) {
          const folder = (clusterHits[0].object as THREE.Mesh).userData.folder as string | undefined;
          if (folder) {
            p.onSelectFile(null);
            p.onSelectStation(null);
            p.onSelectCluster?.(folder);
            return;
          }
        }
      }
      // Station hit volumes.
      const stationHits = raycaster.intersectObjects(refs.stationHitMeshes, false);
      if (stationHits.length > 0) {
        const key = (stationHits[0].object as THREE.Mesh).userData.stationKey as string | undefined;
        if (key) {
          p.onSelectStation(key);
          return;
        }
      }
      // File particles.
      if (refs.particleMesh && refs.sim.count > 0 && !refs.sim.clustered) {
        const particleHits = raycaster.intersectObject(refs.particleMesh, false);
        if (particleHits.length > 0) {
          const instanceId = particleHits[0].instanceId;
          if (typeof instanceId === 'number' && refs.sim.paths[instanceId]) {
            p.onSelectFile(refs.sim.paths[instanceId]);
            return;
          }
        }
      }
      // Empty space: clear the selection.
      p.onSelectStation(null);
      p.onSelectFile(null);
    };
    renderer.domElement.addEventListener('pointerdown', onPointerDown);
    renderer.domElement.addEventListener('pointerup', onPointerUp);

    /* ---- User grabbing the camera cancels a preset move ---- */
    /**
     * Yield camera control to the user when an orbit gesture begins.
     */
    const onControlsStart = (): void => {
      refs.desiredCamPos = null;
      refs.desiredTarget = null;
    };
    controls.addEventListener('start', onControlsStart);

    /* ---- Pause rendering while the tab is hidden ---- */
    /**
     * Suspend drawing for a hidden document and resume without creating a second frame loop.
     */
    const onVisibility = (): void => {
      if (refs.disposed) return;
      if (document.hidden) {
        cancelAnimationFrame(refs.rafId);
        refs.rafId = 0;
      } else if (refs.rafId === 0) {
        refs.clock.getDelta();
        refs.rafId = requestAnimationFrame(animate);
      }
    };
    document.addEventListener('visibilitychange', onVisibility);

    return () => {
      refs.disposed = true;
      cancelAnimationFrame(refs.rafId);
      resizeObserver.disconnect();
      renderer.domElement.removeEventListener('pointerdown', onPointerDown);
      renderer.domElement.removeEventListener('pointerup', onPointerUp);
      controls.removeEventListener('start', onControlsStart);
      document.removeEventListener('visibilitychange', onVisibility);
      controls.dispose();
      disposeObject(refs.scene);
      renderer.dispose();
      if (renderer.domElement.parentElement === container) {
        container.removeChild(renderer.domElement);
      }
      sceneRef.current = null;
    };
    // Mount once: the loop reads live values through refs.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  /* ---- Sync props into the scene ---- */
  useEffect(() => {
    const refs = sceneRef.current;
    if (!refs) return;
    const scanRunning = stages.some((s) => s.status === 'running');

    // Station statuses drive the glow rings.
    refs.statuses = STATIONS.map((s) => stationStatus(s.key, stages, tools));

    // Station label counters (redraw only when the text changes).
    STATIONS.forEach((station, i) => {
      const n = stationFileCount(station.key, files);
      const subline =
        station.key === 'normalization' && counts
          ? `${n} files · ${counts.total_findings} findings`
          : `${n} ${n === 1 ? 'file' : 'files'}`;
      if (refs.labelLastText[i] !== subline) {
        refs.labelLastText[i] = subline;
        drawLabel(refs.labelCanvases[i], station.label, subline, station.color);
        refs.labelTextures[i].needsUpdate = true;
      }
    });

    // Toggles.
    refs.pathMesh.visible = showPaths;
    refs.labelSprites.forEach((s) => {
      s.visible = showLabels;
    });
    refs.clusterSprites.forEach((s) => {
      s.visible = showLabels;
    });
    refs.renderer.setPixelRatio(Math.min(window.devicePixelRatio, lowPower ? 1 : 2));

    // Camera preset.
    const preset = CAMERA_PRESETS[cameraPreset];
    refs.desiredCamPos = new THREE.Vector3(...preset.pos);
    refs.desiredTarget = new THREE.Vector3(...preset.target);

    // Particles vs clusters.
    const clustered = files.length > CLUSTER_THRESHOLD;
    const sim = refs.sim;
    const prevPaths = sim.paths;

    if (clustered) {
      sim.clustered = true;
      sim.count = 0;
      if (refs.particleMesh) refs.particleMesh.count = 0;
      // Rebuild one sphere per top-level folder.
      disposeObject(refs.clusterGroup);
      refs.clusterGroup.clear();
      refs.clusterMeshes = [];
      refs.clusterSprites = [];
      const folders = new Map<string, LiveFile[]>();
      for (const f of files) {
        const folder = topFolder(f.file_path);
        const list = folders.get(folder);
        if (list) list.push(f);
        else folders.set(folder, [f]);
      }
      let idx = 0;
      for (const [folder, folderFiles] of folders) {
        const stateCounts = new Map<string, number>();
        for (const f of folderFiles) {
          const c = fileColorHex(f, scanRunning);
          stateCounts.set(c, (stateCounts.get(c) ?? 0) + 1);
        }
        let majority = COLOR_QUEUED;
        let majorityCount = -1;
        for (const [c, n] of stateCounts) {
          if (n > majorityCount) {
            majority = c;
            majorityCount = n;
          }
        }
        const radius = Math.min(2.4, 0.7 + 0.45 * Math.sqrt(folderFiles.length));
        const sphere = new THREE.Mesh(
          new THREE.SphereGeometry(radius, 24, 16),
          stdMat(majority, 0.5),
        );
        const angle = idx * 2.399;
        const ringR = 8 + (idx % 3) * 2.5;
        sphere.position.set(Math.cos(angle) * ringR, 1.4, Math.sin(angle) * ringR * 0.55 - 1);
        sphere.userData.folder = folder;
        refs.clusterGroup.add(sphere);
        refs.clusterMeshes.push(sphere);
        const { canvas, texture, sprite } = makeLabelTexture(
          folder,
          `${folderFiles.length} ${folderFiles.length === 1 ? 'file' : 'files'}`,
          '#eef2f7',
        );
        void canvas;
        void texture;
        sprite.position.copy(sphere.position).add(new THREE.Vector3(0, radius + 1.4, 0));
        sprite.visible = showLabels;
        refs.clusterGroup.add(sprite);
        refs.clusterSprites.push(sprite);
        idx++;
      }
    } else {
      // Per-file particles.
      if (sim.clustered) {
        disposeObject(refs.clusterGroup);
        refs.clusterGroup.clear();
        refs.clusterMeshes = [];
        refs.clusterSprites = [];
      }
      sim.clustered = false;

      // Grow the InstancedMesh capacity when the file list outgrows it.
      if (refs.particleMesh && files.length > refs.particleCapacity) {
        const old = refs.particleMesh;
        refs.scene.remove(old);
        old.dispose();
        const capacity = Math.max(files.length, refs.particleCapacity * 2);
        const next = new THREE.InstancedMesh(refs.particleGeo, refs.particleMat, capacity);
        next.instanceMatrix.setUsage(THREE.DynamicDrawUsage);
        next.frustumCulled = false;
        refs.scene.add(next);
        refs.particleMesh = next;
        refs.particleCapacity = capacity;
      }

      const prevIndex = new Map<string, number>();
      prevPaths.forEach((p, i) => prevIndex.set(p, i));
      const count = files.length;
      const cur = new Float32Array(count * 3);
      const target = new Float32Array(count * 3);
      const phase = new Float32Array(count);
      const baseScale = new Float32Array(count);
      const color = new THREE.Color();
      files.forEach((file, i) => {
        const h1 = hash01(file.file_path);
        const h2 = hash01(`${file.file_path}#2`);
        const h3 = hash01(`${file.file_path}#3`);
        const placement = fileArcPosition(file, scanRunning);
        arcPoint(placement.t, tmpVec);
        const jx = (h1 - 0.5) * 2.4;
        const jz = (h2 - 0.5) * 2.0;
        const y = 1.1 + h3 * 0.9;
        target[i * 3] = tmpVec.x + jx;
        target[i * 3 + 1] = y;
        target[i * 3 + 2] = tmpVec.z + jz;
        const prev = prevIndex.get(file.file_path);
        if (prev !== undefined && prev * 3 + 2 < sim.cur.length) {
          cur[i * 3] = sim.cur[prev * 3];
          cur[i * 3 + 1] = sim.cur[prev * 3 + 1];
          cur[i * 3 + 2] = sim.cur[prev * 3 + 2];
        } else {
          cur[i * 3] = target[i * 3];
          cur[i * 3 + 1] = target[i * 3 + 1];
          cur[i * 3 + 2] = target[i * 3 + 2];
        }
        phase[i] = h1 * Math.PI * 2;
        // Completed / failed particles hide via zero scale when toggled off.
        const failed = fileIsFailed(file);
        const completed = file.status === 'completed' && !failed;
        baseScale[i] = (!showCompleted && completed) || (!showFailed && failed) ? 0 : 1;
        color.set(fileColorHex(file, scanRunning));
        refs.particleMesh?.setColorAt(i, color);
      });
      sim.count = count;
      sim.paths = files.map((f) => f.file_path);
      sim.cur = cur;
      sim.target = target;
      sim.phase = phase;
      sim.baseScale = baseScale;
      if (refs.particleMesh) {
        refs.particleMesh.count = count;
        if (refs.particleMesh.instanceColor) refs.particleMesh.instanceColor.needsUpdate = true;
      }
    }

    // Particle / cluster visibility.
    if (refs.particleMesh) refs.particleMesh.visible = showParticles;
    refs.clusterGroup.visible = showParticles;
  }, [
    files,
    stages,
    tools,
    counts,
    showParticles,
    showPaths,
    showLabels,
    showCompleted,
    showFailed,
    lowPower,
    cameraPreset,
  ]);

  return <div ref={containerRef} className="live-scene-canvas" style={{ width: '100%', height: '100%' }} />;
}
