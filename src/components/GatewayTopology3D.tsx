import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { RoomEnvironment } from 'three/addons/environments/RoomEnvironment.js';
import {
  ChevronDown,
  ChevronUp,
  Layers,
  ShieldAlert,
  ShieldCheck,
  Clock,
  RotateCcw,
} from 'lucide-react';

export interface Gateway3DStats {
  allowed?: number;
  blocked?: number;
  pending?: number;
  activeAgents?: number;
}

interface GatewayTopology3DProps {
  mode: 'embedded' | 'fullscreen';
  stats?: Gateway3DStats;
  onSimulateTraffic?: (kind: 'ALLOW' | 'BLOCK' | 'APPROVAL') => void;
}

type CameraPresetKey = 'overview' | 'gateway' | 'agents' | 'vaults';

const CAMERA_PRESETS: Record<
  CameraPresetKey,
  { pos: [number, number, number]; target: [number, number, number]; label: string }
> = {
  overview: { pos: [0, 7.6, 14.2], target: [0, 1.5, 0], label: 'Overview' },
  gateway: { pos: [3.2, 4.4, 6.2], target: [0, 2.2, 0], label: 'Gateway Core' },
  agents: { pos: [-8.2, 4.6, 7.5], target: [-5.6, 1.3, 0], label: 'Agent Ingress' },
  vaults: { pos: [8.4, 4.6, 7.5], target: [5.6, 1.3, 0], label: 'Protected Vaults' },
};

const ENGINE_LAYERS = [
  { name: 'Identity Verification', color: 0x3b82f6, detail: 'Verifies cryptographic agent API keys and rejects impersonation.' },
  { name: 'RBAC / ABAC Policy Engine', color: 0x6366f1, detail: 'Evaluates priority rules, resource classifications, and time bounds.' },
  { name: 'Prompt Injection Detector', color: 0x8b5cf6, detail: 'Hybrid regex, rule-based, and source-trust override screening.' },
  { name: 'DLP & Secret Scanner', color: 0x0ea5e9, detail: 'Redacts API keys, PII, SSNs, and blocks unauthorized external exfil.' },
  { name: 'Risk Scoring Engine', color: 0xf59e0b, detail: 'Weighted formula R = 0.25P + 0.20D + 0.20A + 0.20T + 0.15B.' },
  { name: 'Policy Decision & Audit', color: 0x10b981, detail: 'Deterministic Allow / Block / HITL gate + SHA-256 hash chain.' },
];

// Pre-allocated scratch objects outside animation loop (zero GC in rAF)
const _v3A = new THREE.Vector3();
const _v3B = new THREE.Vector3();
const _quat = new THREE.Quaternion();
const _scale = new THREE.Vector3();
const _mat4 = new THREE.Matrix4();
const _color = new THREE.Color();

function createBrushedMetalTextures(maxAniso: number) {
  const size = 256;
  const colorCanvas = document.createElement('canvas');
  colorCanvas.width = size;
  colorCanvas.height = size;
  const cCtx = colorCanvas.getContext('2d')!;

  cCtx.fillStyle = '#1d293f';
  cCtx.fillRect(0, 0, size, size);
  for (let y = 0; y < size; y += 2) {
    const shade = 26 + ((y * 17) % 14);
    cCtx.fillStyle = `rgb(${shade}, ${shade + 10}, ${shade + 28})`;
    cCtx.fillRect(0, y, size, 1);
  }
  // Subtle circuit traces
  cCtx.strokeStyle = 'rgba(96, 165, 250, 0.22)';
  cCtx.lineWidth = 1;
  for (let i = 16; i < size; i += 32) {
    cCtx.beginPath();
    cCtx.moveTo(0, i);
    cCtx.lineTo(size, i);
    cCtx.stroke();
  }

  const bumpCanvas = document.createElement('canvas');
  bumpCanvas.width = size;
  bumpCanvas.height = size;
  const bCtx = bumpCanvas.getContext('2d')!;
  bCtx.fillStyle = '#808080';
  bCtx.fillRect(0, 0, size, size);
  for (let y = 0; y < size; y += 2) {
    const g = 115 + ((y * 29) % 30);
    bCtx.fillStyle = `rgb(${g},${g},${g})`;
    bCtx.fillRect(0, y, size, 1);
  }

  const map = new THREE.CanvasTexture(colorCanvas);
  map.colorSpace = THREE.SRGBColorSpace;
  map.wrapS = map.wrapT = THREE.RepeatWrapping;
  map.anisotropy = maxAniso;

  const bumpMap = new THREE.CanvasTexture(bumpCanvas);
  bumpMap.wrapS = bumpMap.wrapT = THREE.RepeatWrapping;
  bumpMap.anisotropy = maxAniso;

  return { map, bumpMap };
}

function createFloorGridTexture(maxAniso: number) {
  const size = 512;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d')!;
  ctx.fillStyle = '#081021';
  ctx.fillRect(0, 0, size, size);

  ctx.strokeStyle = 'rgba(59, 130, 246, 0.14)';
  ctx.lineWidth = 1;
  const step = 32;
  for (let i = 0; i <= size; i += step) {
    ctx.beginPath();
    ctx.moveTo(i, 0);
    ctx.lineTo(i, size);
    ctx.stroke();
    ctx.beginPath();
    ctx.moveTo(0, i);
    ctx.lineTo(size, i);
    ctx.stroke();
  }
  ctx.strokeStyle = 'rgba(99, 102, 241, 0.25)';
  ctx.lineWidth = 2;
  ctx.strokeRect(1, 1, size - 2, size - 2);

  const tex = new THREE.CanvasTexture(canvas);
  tex.colorSpace = THREE.SRGBColorSpace;
  tex.wrapS = tex.wrapT = THREE.RepeatWrapping;
  tex.repeat.set(8, 8);
  tex.anisotropy = maxAniso;
  return tex;
}

function createContactShadowTexture() {
  const size = 128;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d')!;
  const grad = ctx.createRadialGradient(64, 64, 8, 64, 64, 60);
  grad.addColorStop(0, 'rgba(0, 0, 0, 0.72)');
  grad.addColorStop(0.55, 'rgba(0, 0, 0, 0.30)');
  grad.addColorStop(1, 'rgba(0, 0, 0, 0.0)');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, size, size);
  const tex = new THREE.CanvasTexture(canvas);
  return tex;
}

function createHexShape(radius: number): THREE.Shape {
  const shape = new THREE.Shape();
  for (let i = 0; i < 6; i++) {
    const angle = (i / 6) * Math.PI * 2 + Math.PI / 6;
    const x = Math.cos(angle) * radius;
    const y = Math.sin(angle) * radius;
    if (i === 0) shape.moveTo(x, y);
    else shape.lineTo(x, y);
  }
  shape.closePath();
  return shape;
}

/**
 * Composite 6-part procedural AI Agent Node grounded at bottom-center (y = 0)
 */
function buildAgentAssembly(
  label: string,
  accentHex: number,
  metalMat: THREE.MeshStandardMaterial,
  matteChassisMat: THREE.MeshStandardMaterial,
  shadowTex: THREE.Texture
): THREE.Group {
  const group = new THREE.Group();
  group.userData = {
    inspectTitle: label,
    inspectType: 'AI Agent Node',
    inspectDetail:
      'Autonomous reasoning agent routing every tool call through AgentFence SDK.',
  };

  // 1. Soft radial contact shadow flush above floor
  const shadowMesh = new THREE.Mesh(
    new THREE.CircleGeometry(1.35, 24),
    new THREE.MeshBasicMaterial({
      map: shadowTex,
      transparent: true,
      depthWrite: false,
      opacity: 0.6,
    })
  );
  shadowMesh.rotation.x = -Math.PI / 2;
  shadowMesh.position.y = 0.02;
  group.add(shadowMesh);

  // 2. Stepped hexagonal plinth (ExtrudeGeometry with bevel)
  const plinthGeo = new THREE.ExtrudeGeometry(createHexShape(0.95), {
    depth: 0.24,
    bevelEnabled: true,
    bevelThickness: 0.04,
    bevelSize: 0.04,
    bevelSegments: 2,
  });
  plinthGeo.rotateX(-Math.PI / 2);
  const plinth = new THREE.Mesh(plinthGeo, matteChassisMat);
  plinth.position.y = 0.04;
  plinth.castShadow = true;
  plinth.receiveShadow = true;
  group.add(plinth);

  // 3. Lower brushed-metal collar (LatheGeometry)
  const collarPoints = [
    new THREE.Vector2(0.55, 0),
    new THREE.Vector2(0.68, 0.12),
    new THREE.Vector2(0.62, 0.42),
    new THREE.Vector2(0.52, 0.55),
  ];
  const collar = new THREE.Mesh(
    new THREE.LatheGeometry(collarPoints, 24),
    metalMat
  );
  collar.position.y = 0.28;
  collar.castShadow = true;
  group.add(collar);

  // 4. Primary faceted neural core housing
  const coreBody = new THREE.Mesh(
    new THREE.CylinderGeometry(0.46, 0.54, 0.95, 6),
    matteChassisMat
  );
  coreBody.position.y = 1.25;
  coreBody.castShadow = true;
  group.add(coreBody);

  // 5. Accent visor ring (high gloss vs matte chassis, roughness delta >= 0.45)
  const accentMat = new THREE.MeshStandardMaterial({
    color: accentHex,
    emissive: accentHex,
    emissiveIntensity: 0.7,
    roughness: 0.18,
    metalness: 0.35,
  });
  const visorRing = new THREE.Mesh(
    new THREE.TorusGeometry(0.51, 0.055, 12, 32),
    accentMat
  );
  visorRing.rotation.x = Math.PI / 2;
  visorRing.position.y = 1.38;
  group.add(visorRing);

  // 6. Upper sensor crown & telemetry fin
  const crown = new THREE.Mesh(
    new THREE.CylinderGeometry(0.24, 0.42, 0.26, 6),
    metalMat
  );
  crown.position.y = 1.85;
  crown.castShadow = true;
  group.add(crown);

  const emitterTip = new THREE.Mesh(
    new THREE.OctahedronGeometry(0.18, 0),
    accentMat
  );
  emitterTip.position.y = 2.15;
  group.add(emitterTip);

  return group;
}

/**
 * Composite 7-part Protected Infrastructure Vault grounded at y = 0
 */
function buildVaultAssembly(
  label: string,
  accentHex: number,
  metalMat: THREE.MeshStandardMaterial,
  matteBodyMat: THREE.MeshStandardMaterial,
  shadowTex: THREE.Texture
): THREE.Group {
  const group = new THREE.Group();
  group.userData = {
    inspectTitle: label,
    inspectType: 'Protected Tool / Resource Vault',
    inspectDetail:
      'Isolated downstream resource unreachable unless AgentFence emits ALLOW or verified HITL token.',
  };

  // 1. Contact shadow
  const shadow = new THREE.Mesh(
    new THREE.CircleGeometry(1.4, 24),
    new THREE.MeshBasicMaterial({
      map: shadowTex,
      transparent: true,
      depthWrite: false,
      opacity: 0.6,
    })
  );
  shadow.rotation.x = -Math.PI / 2;
  shadow.position.y = 0.02;
  group.add(shadow);

  // 2. Armored base plinth
  const base = new THREE.Mesh(
    new THREE.BoxGeometry(1.5, 0.28, 1.5),
    metalMat
  );
  base.position.y = 0.14;
  base.castShadow = true;
  base.receiveShadow = true;
  group.add(base);

  // 3. Matte armored cabinet
  const body = new THREE.Mesh(
    new THREE.BoxGeometry(1.22, 1.5, 1.22),
    matteBodyMat
  );
  body.position.y = 1.03;
  body.castShadow = true;
  group.add(body);

  // 4-6. Three horizontal metallic cooling louvers
  for (let i = 0; i < 3; i++) {
    const louver = new THREE.Mesh(
      new THREE.BoxGeometry(1.3, 0.08, 1.3),
      metalMat
    );
    louver.position.y = 0.62 + i * 0.42;
    group.add(louver);
  }

  // 7. Glossy accent lock bezel
  const lockMat = new THREE.MeshStandardMaterial({
    color: accentHex,
    emissive: accentHex,
    emissiveIntensity: 0.65,
    roughness: 0.2,
    metalness: 0.4,
  });
  const bezel = new THREE.Mesh(new THREE.BoxGeometry(0.84, 0.12, 0.08), lockMat);
  bezel.position.set(0, 1.56, 0.62);
  group.add(bezel);

  // 8. Top vault cap
  const cap = new THREE.Mesh(
    new THREE.CylinderGeometry(0.52, 0.68, 0.22, 8),
    metalMat
  );
  cap.position.y = 1.89;
  cap.castShadow = true;
  group.add(cap);

  return group;
}

/**
 * Composite 12-part Central AgentFence Zero-Trust Gateway Monolith
 */
function buildGatewayMonolith(
  metalMat: THREE.MeshStandardMaterial,
  matteDarkMat: THREE.MeshStandardMaterial,
  shadowTex: THREE.Texture,
  isSoftwareGl: boolean
): {
  group: THREE.Group;
  engineRings: THREE.Mesh[];
  shieldCore: THREE.Mesh;
  beaconCrown: THREE.Mesh;
} {
  const group = new THREE.Group();
  group.userData = {
    inspectTitle: 'AgentFence Zero-Trust Gateway Core',
    inspectType: '6-Stage Security Enforcement Engine',
    inspectDetail:
      'Fail-closed interception layer combining Identity, RBAC/ABAC, Prompt Injection, DLP, Risk Scoring, and Tamper-Evident Audit Logging.',
  };

  // 1. Contact shadow
  const shadow = new THREE.Mesh(
    new THREE.CircleGeometry(2.8, 32),
    new THREE.MeshBasicMaterial({
      map: shadowTex,
      transparent: true,
      depthWrite: false,
      opacity: 0.72,
    })
  );
  shadow.rotation.x = -Math.PI / 2;
  shadow.position.y = 0.02;
  group.add(shadow);

  // 2. Stepped octagonal foundation (LatheGeometry)
  const baseProfile = [
    new THREE.Vector2(0.01, 0),
    new THREE.Vector2(2.25, 0),
    new THREE.Vector2(2.15, 0.22),
    new THREE.Vector2(1.85, 0.26),
    new THREE.Vector2(1.72, 0.5),
    new THREE.Vector2(1.15, 0.56),
    new THREE.Vector2(0.01, 0.56),
  ];
  const basePedestal = new THREE.Mesh(
    new THREE.LatheGeometry(baseProfile, 8),
    matteDarkMat
  );
  basePedestal.castShadow = true;
  basePedestal.receiveShadow = true;
  group.add(basePedestal);

  // 3. Central titanium spine column
  const spine = new THREE.Mesh(
    new THREE.CylinderGeometry(0.42, 0.55, 3.6, 8),
    metalMat
  );
  spine.position.y = 2.2;
  spine.castShadow = true;
  group.add(spine);

  // 4. Four structural buttress pylons
  for (let i = 0; i < 4; i++) {
    const angle = (i / 4) * Math.PI * 2 + Math.PI / 4;
    const pylon = new THREE.Mesh(
      new THREE.BoxGeometry(0.22, 2.8, 0.36),
      matteDarkMat
    );
    pylon.position.set(Math.cos(angle) * 1.48, 1.85, Math.sin(angle) * 1.48);
    pylon.rotation.y = -angle;
    pylon.castShadow = true;
    group.add(pylon);
  }

  // 5-10. Six separable Security Engine Rings (animated via Exploded View slider)
  const engineRings: THREE.Mesh[] = [];
  ENGINE_LAYERS.forEach((layer, idx) => {
    const ringMat = new THREE.MeshStandardMaterial({
      color: layer.color,
      emissive: layer.color,
      emissiveIntensity: 0.45,
      roughness: 0.22,
      metalness: 0.72,
    });
    const radius = 1.18 - idx * 0.04;
    const ring = new THREE.Mesh(
      new THREE.TorusGeometry(radius, 0.085, 14, 40),
      ringMat
    );
    ring.rotation.x = Math.PI / 2;
    const baseY = 0.92 + idx * 0.44;
    ring.position.y = baseY;
    ring.userData = {
      baseY,
      index: idx,
      inspectTitle: `Stage ${idx + 1}: ${layer.name}`,
      inspectType: 'Security Engine Layer',
      inspectDetail: layer.detail,
    };
    group.add(ring);
    engineRings.push(ring);
  });

  // 11. Optical crystal shield core
  const shieldCoreMat = new THREE.MeshPhysicalMaterial({
    color: 0x3b82f6,
    emissive: 0x1d4ed8,
    emissiveIntensity: 0.35,
    roughness: 0.12,
    metalness: 0.1,
    transmission: isSoftwareGl ? 0 : 0.75,
    transparent: true,
    opacity: isSoftwareGl ? 0.52 : 0.92,
    ior: 1.55,
    thickness: 0.8,
    clearcoat: 1.0,
    depthWrite: false,
  });
  const shieldCore = new THREE.Mesh(
    new THREE.OctahedronGeometry(0.66, 1),
    shieldCoreMat
  );
  shieldCore.position.y = 2.25;
  shieldCore.renderOrder = 4;
  group.add(shieldCore);

  // 12. Upper enforcement crown
  const crownMat = new THREE.MeshStandardMaterial({
    color: 0x60a5fa,
    emissive: 0x2563eb,
    emissiveIntensity: 0.65,
    roughness: 0.2,
    metalness: 0.85,
  });
  const beaconCrown = new THREE.Mesh(
    new THREE.TorusGeometry(0.75, 0.07, 12, 32),
    crownMat
  );
  beaconCrown.rotation.x = Math.PI / 2;
  beaconCrown.position.y = 3.95;
  group.add(beaconCrown);

  return { group, engineRings, shieldCore, beaconCrown };
}

export function GatewayTopology3D({
  mode,
  stats,
  onSimulateTraffic,
}: GatewayTopology3DProps) {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const [dockOpen, setDockOpen] = useState(mode === 'fullscreen');
  const [explodeFactor, setExplodeFactor] = useState(0);
  const [activePreset, setActivePreset] = useState<CameraPresetKey>('overview');
  const [trafficMode, setTrafficMode] = useState<'MIXED' | 'ALLOW' | 'BLOCK' | 'APPROVAL'>('MIXED');
  const [selectedNode, setSelectedNode] = useState<{
    title: string;
    type: string;
    detail: string;
  } | null>(null);
  const [webglError, setWebglError] = useState(false);

  // Mutable refs read by Three.js loop so React state never tears down WebGLRenderer
  const explodeTargetRef = useRef(0);
  const trafficModeRef = useRef<'MIXED' | 'ALLOW' | 'BLOCK' | 'APPROVAL'>('MIXED');
  const cameraGoalRef = useRef<{
    pos: THREE.Vector3;
    target: THREE.Vector3;
    active: boolean;
  }>({
    pos: new THREE.Vector3(...CAMERA_PRESETS.overview.pos),
    target: new THREE.Vector3(...CAMERA_PRESETS.overview.target),
    active: false,
  });

  useEffect(() => {
    explodeTargetRef.current = explodeFactor;
  }, [explodeFactor]);

  useEffect(() => {
    trafficModeRef.current = trafficMode;
  }, [trafficMode]);

  useEffect(() => {
    if (mode !== 'fullscreen') return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (
        e.key.toLowerCase() === 'h' &&
        document.activeElement?.tagName !== 'INPUT' &&
        document.activeElement?.tagName !== 'TEXTAREA'
      ) {
        setDockOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mode]);

  const applyCameraPreset = (key: CameraPresetKey) => {
    setActivePreset(key);
    const preset = CAMERA_PRESETS[key];
    cameraGoalRef.current.pos.set(...preset.pos);
    cameraGoalRef.current.target.set(...preset.target);
    cameraGoalRef.current.active = true;
  };

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    // Detect software WebGL via GPU renderer string (never user agent)
    const isSoftwareGl = (() => {
      try {
        const probeCanvas = document.createElement('canvas');
        const gl = probeCanvas.getContext('webgl2') || probeCanvas.getContext('webgl');
        if (!gl) return true;
        const ext = gl.getExtension('WEBGL_debug_renderer_info');
        const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
        const gpu = String(gl.getParameter(param));
        gl.getExtension('WEBGL_lose_context')?.loseContext();
        return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
      } catch {
        return true;
      }
    })();

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: !isSoftwareGl,
        powerPreference: 'high-performance',
        alpha: false,
      });
    } catch {
      setWebglError(true);
      return;
    }

    const width = container.clientWidth || 800;
    const height = container.clientHeight || 480;

    renderer.setSize(width, height);
    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.12;
    renderer.setPixelRatio(
      isSoftwareGl ? 1 : Math.min(window.devicePixelRatio, 2)
    );
    renderer.shadowMap.enabled = !isSoftwareGl;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;

    container.innerHTML = '';
    container.appendChild(renderer.domElement);

    const onContextLost = (ev: Event) => {
      ev.preventDefault();
      setWebglError(true);
    };
    renderer.domElement.addEventListener('webglcontextlost', onContextLost);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x060b17);
    scene.fog = new THREE.FogExp2(0x060b17, 0.026);

    // Mandatory studio environment reflections (RoomEnvironment + PMREMGenerator)
    const pmrem = new THREE.PMREMGenerator(renderer);
    const envTex = pmrem.fromScene(new RoomEnvironment(), 0.04).texture;
    scene.environment = envTex;
    pmrem.dispose();

    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 120);
    const startPreset =
      mode === 'embedded'
        ? { pos: [0, 6.4, 12.6], target: [0, 1.6, 0] }
        : CAMERA_PRESETS.overview;
    camera.position.set(startPreset.pos[0], startPreset.pos[1], startPreset.pos[2]);

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.target.set(
      startPreset.target[0],
      startPreset.target[1],
      startPreset.target[2]
    );
    controls.enableDamping = !isSoftwareGl;
    controls.dampingFactor = 0.06;
    controls.minDistance = 4.5;
    controls.maxDistance = 24;
    controls.maxPolarAngle = Math.PI / 2 - 0.06;
    controls.update();

    // Cancel scripted camera transition immediately when user interacts
    const onControlStart = () => {
      cameraGoalRef.current.active = false;
    };
    controls.addEventListener('start', onControlStart);

    // Warm/cool studio lighting rig (1 shadow caster with tight frustum)
    const hemiLight = new THREE.HemisphereLight(0x8bb4f8, 0x0f172a, 0.9);
    scene.add(hemiLight);

    const keyLight = new THREE.DirectionalLight(0xfff1dc, 2.1);
    keyLight.position.set(8, 13, 9);
    keyLight.castShadow = !isSoftwareGl;
    keyLight.shadow.mapSize.set(1024, 1024);
    keyLight.shadow.camera.near = 2;
    keyLight.shadow.camera.far = 35;
    keyLight.shadow.camera.left = -12;
    keyLight.shadow.camera.right = 12;
    keyLight.shadow.camera.top = 10;
    keyLight.shadow.camera.bottom = -10;
    keyLight.shadow.bias = -0.0005;
    keyLight.shadow.normalBias = 0.02;
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x6366f1, 0.95);
    rimLight.position.set(-9, 7, -8);
    scene.add(rimLight);

    // Procedural textures & shared PBR materials (roughness delta >= 0.25)
    const maxAniso = renderer.capabilities.getMaxAnisotropy();
    const { map: metalMap, bumpMap: metalBump } = createBrushedMetalTextures(maxAniso);
    const floorTex = createFloorGridTexture(maxAniso);
    const shadowTex = createContactShadowTexture();

    const brushedMetalMat = new THREE.MeshStandardMaterial({
      color: 0xffffff,
      map: metalMap,
      bumpMap: metalBump,
      bumpScale: 0.03,
      roughness: 0.28,
      metalness: 0.85,
    });

    const matteChassisMat = new THREE.MeshStandardMaterial({
      color: 0x111c33,
      roughness: 0.78,
      metalness: 0.15,
    });

    const floorMesh = new THREE.Mesh(
      new THREE.PlaneGeometry(60, 60),
      new THREE.MeshStandardMaterial({
        color: 0xffffff,
        map: floorTex,
        roughness: 0.88,
        metalness: 0.12,
      })
    );
    floorMesh.rotation.x = -Math.PI / 2;
    floorMesh.position.y = 0;
    floorMesh.receiveShadow = true;
    scene.add(floorMesh);

    // Build 3 AI Agent assemblies (left side ingress, x = -5.6)
    const agentSpecs = [
      { label: 'Research Agent', z: -2.8, color: 0x3b82f6 },
      { label: 'Email Agent', z: 0.0, color: 0x8b5cf6 },
      { label: 'Database Agent', z: 2.8, color: 0x0ea5e9 },
    ];
    const interactables: THREE.Object3D[] = [];
    const agentPositions: THREE.Vector3[] = [];

    agentSpecs.forEach((spec) => {
      const node = buildAgentAssembly(
        spec.label,
        spec.color,
        brushedMetalMat,
        matteChassisMat,
        shadowTex
      );
      node.position.set(-5.6, 0, spec.z);
      scene.add(node);
      interactables.push(node);
      agentPositions.push(new THREE.Vector3(-5.6, 1.38, spec.z));
    });

    // Build Central AgentFence Zero-Trust Gateway Core (x = 0)
    const gateway = buildGatewayMonolith(
      brushedMetalMat,
      matteChassisMat,
      shadowTex,
      isSoftwareGl
    );
    scene.add(gateway.group);
    interactables.push(gateway.group);

    // Build 3 Protected Resource Vaults (right side egress, x = +5.6)
    const vaultSpecs = [
      { label: 'Document Vault', z: -2.8, color: 0x10b981 },
      { label: 'Enterprise Mail Relay', z: 0.0, color: 0xf59e0b },
      { label: 'Customer DB Vault', z: 2.8, color: 0x10b981 },
    ];
    const vaultPositions: THREE.Vector3[] = [];

    vaultSpecs.forEach((spec) => {
      const vault = buildVaultAssembly(
        spec.label,
        spec.color,
        brushedMetalMat,
        matteChassisMat,
        shadowTex
      );
      vault.position.set(5.6, 0, spec.z);
      scene.add(vault);
      interactables.push(vault);
      vaultPositions.push(new THREE.Vector3(5.6, 1.38, spec.z));
    });

    // Build curved TubeGeometry optical conduits connecting Agents -> Gateway -> Vaults
    const ingressCurves: THREE.CatmullRomCurve3[] = [];
    const egressCurves: THREE.CatmullRomCurve3[] = [];
    const conduitMat = new THREE.MeshStandardMaterial({
      color: 0x1e3a5f,
      emissive: 0x1e40af,
      emissiveIntensity: 0.25,
      roughness: 0.35,
      metalness: 0.7,
    });

    for (let i = 0; i < 3; i++) {
      const aPos = agentPositions[i];
      const vPos = vaultPositions[i];
      const inCurve = new THREE.CatmullRomCurve3([
        aPos.clone(),
        new THREE.Vector3(-2.8, 1.9 + i * 0.15, aPos.z * 0.55),
        new THREE.Vector3(-1.15, 1.8 + i * 0.22, aPos.z * 0.12),
      ]);
      ingressCurves.push(inCurve);
      scene.add(
        new THREE.Mesh(
          new THREE.TubeGeometry(inCurve, 28, 0.05, 8, false),
          conduitMat
        )
      );

      const outCurve = new THREE.CatmullRomCurve3([
        new THREE.Vector3(1.15, 1.8 + i * 0.22, vPos.z * 0.12),
        new THREE.Vector3(2.8, 1.9 + i * 0.15, vPos.z * 0.55),
        vPos.clone(),
      ]);
      egressCurves.push(outCurve);
      scene.add(
        new THREE.Mesh(
          new THREE.TubeGeometry(outCurve, 28, 0.05, 8, false),
          conduitMat
        )
      );
    }

    // InstancedMesh for 36 live telemetry packets (high performance, single draw call)
    const PACKET_COUNT = 36;
    const packetGeo = new THREE.OctahedronGeometry(0.13, 0);
    const packetMat = new THREE.MeshStandardMaterial({
      color: 0xffffff,
      roughness: 0.2,
      metalness: 0.3,
      emissive: 0x222222,
    });
    const packetMesh = new THREE.InstancedMesh(packetGeo, packetMat, PACKET_COUNT);
    packetMesh.frustumCulled = false;
    scene.add(packetMesh);

    const packets = Array.from({ length: PACKET_COUNT }, (_, i) => ({
      lane: i % 3,
      progress: (i / PACKET_COUNT) * 2.0, // 0..1 ingress, 1..2 egress/hold/deflect
      speed: 0.28 + (i % 5) * 0.05,
      defaultKind: (i % 6 === 0
        ? 'BLOCK'
        : i % 5 === 0
        ? 'APPROVAL'
        : 'ALLOW') as 'ALLOW' | 'BLOCK' | 'APPROVAL',
    }));

    // Raycaster for click-to-inspect
    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();
    const onPointerClick = (ev: MouseEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((ev.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(interactables, true);
      if (hits.length > 0) {
        let obj: THREE.Object3D | null = hits[0].object;
        while (obj && !obj.userData?.inspectTitle) {
          obj = obj.parent;
        }
        if (obj?.userData?.inspectTitle) {
          setSelectedNode({
            title: obj.userData.inspectTitle,
            type: obj.userData.inspectType,
            detail: obj.userData.inspectDetail,
          });
        }
      }
    };
    renderer.domElement.addEventListener('click', onPointerClick);

    // ResizeObserver for crisp layout integrity
    const ro = new ResizeObserver(() => {
      if (!container) return;
      const w = container.clientWidth;
      const h = container.clientHeight;
      if (w > 0 && h > 0) {
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
        renderer.setSize(w, h);
      }
    });
    ro.observe(container);

    if (!isSoftwareGl) {
      renderer.compile(scene, camera);
    }

    let frameId = 0;
    let disposed = false;
    let currentExplode = 0;
    const startTimeMs = performance.now();
    let lastTimeMs = startTimeMs;

    function afterDraw(cb: () => void) {
      if (disposed) return;
      const gl = renderer.getContext() as WebGL2RenderingContext;
      if (!gl || typeof gl.fenceSync !== 'function') {
        frameId = window.setTimeout(cb, 80);
        return;
      }
      const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
      gl.flush();
      const poll = () => {
        if (disposed) {
          if (sync) gl.deleteSync(sync);
          return;
        }
        const state = sync && gl.getSyncParameter(sync, gl.SYNC_STATUS);
        if (state === gl.UNSIGNALED) {
          frameId = window.setTimeout(poll, 5);
        } else {
          if (sync) gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 80);
        }
      };
      frameId = window.setTimeout(poll, 5);
    }

    function tick() {
      if (disposed) return;
      const nowMs = performance.now();
      const dt = Math.min((nowMs - lastTimeMs) / 1000, 0.1);
      lastTimeMs = nowMs;
      const elapsed = (nowMs - startTimeMs) / 1000;

      // Damped camera preset transitions
      if (cameraGoalRef.current.active) {
        const alpha = 1 - Math.exp(-5.5 * dt);
        camera.position.lerp(cameraGoalRef.current.pos, alpha);
        controls.target.lerp(cameraGoalRef.current.target, alpha);
        if (
          camera.position.distanceTo(cameraGoalRef.current.pos) < 0.04 &&
          controls.target.distanceTo(cameraGoalRef.current.target) < 0.04
        ) {
          cameraGoalRef.current.active = false;
        }
      }
      controls.update();

      // Smooth damped Exploded Engine ring separation
      currentExplode = THREE.MathUtils.damp(
        currentExplode,
        explodeTargetRef.current,
        6,
        dt
      );
      gateway.engineRings.forEach((ring, idx) => {
        const baseY = ring.userData.baseY as number;
        ring.position.y = baseY + currentExplode * (idx - 2.5) * 0.48;
        ring.rotation.z = elapsed * (0.28 + idx * 0.06) * (idx % 2 === 0 ? 1 : -1);
      });

      gateway.shieldCore.rotation.y = elapsed * 0.45;
      gateway.shieldCore.rotation.x = Math.sin(elapsed * 0.6) * 0.18;
      gateway.beaconCrown.rotation.z = -elapsed * 0.35;

      // Update InstancedMesh telemetry packets (zero allocations)
      const overrideMode = trafficModeRef.current;
      for (let i = 0; i < PACKET_COUNT; i++) {
        const p = packets[i];
        p.progress = (p.progress + p.speed * dt) % 2.0;
        const kind = overrideMode === 'MIXED' ? p.defaultKind : overrideMode;

        if (p.progress < 1.0) {
          ingressCurves[p.lane].getPoint(p.progress, _v3A);
          _color.setHex(
            kind === 'BLOCK' ? 0xf87171 : kind === 'APPROVAL' ? 0xfbbf24 : 0x60a5fa
          );
          _scale.setScalar(1.0);
        } else {
          const t = p.progress - 1.0;
          if (kind === 'ALLOW') {
            egressCurves[p.lane].getPoint(t, _v3A);
            _color.setHex(0x10b981);
            _scale.setScalar(1.05);
          } else if (kind === 'BLOCK') {
            // Deflected backward & upward at the Gateway barrier
            _v3A.set(
              -1.2 - t * 2.2,
              2.1 + Math.sin(t * Math.PI) * 1.4,
              (p.lane - 1) * 1.2 + Math.cos(t * 6) * 0.3
            );
            _color.setHex(0xef4444);
            _scale.setScalar(Math.max(0.15, 1.1 - t));
          } else {
            // Approval Hold: orbits the gateway rings awaiting administrator signature
            const orbitAngle = elapsed * 1.6 + i * 0.65;
            _v3A.set(
              Math.cos(orbitAngle) * 1.65,
              1.6 + (p.lane - 1) * 0.45,
              Math.sin(orbitAngle) * 1.65
            );
            _color.setHex(0xf59e0b);
            _scale.setScalar(0.95);
          }
        }

        _v3B.set(0, elapsed * 2 + i, 0);
        _quat.setFromEuler(
          new THREE.Euler(_v3B.x, _v3B.y, _v3B.z)
        );
        _mat4.compose(_v3A, _quat, _scale);
        packetMesh.setMatrixAt(i, _mat4);
        packetMesh.setColorAt(i, _color);
      }
      packetMesh.instanceMatrix.needsUpdate = true;
      if (packetMesh.instanceColor) packetMesh.instanceColor.needsUpdate = true;

      renderer.render(scene, camera);

      if (isSoftwareGl) {
        afterDraw(tick);
      } else {
        frameId = requestAnimationFrame(tick);
      }
    }

    tick();

    return () => {
      disposed = true;
      cancelAnimationFrame(frameId);
      clearTimeout(frameId);
      ro.disconnect();
      controls.removeEventListener('start', onControlStart);
      controls.dispose();
      renderer.domElement.removeEventListener('click', onPointerClick);
      renderer.domElement.removeEventListener('webglcontextlost', onContextLost);
      envTex.dispose();
      metalMap.dispose();
      metalBump.dispose();
      floorTex.dispose();
      shadowTex.dispose();
      scene.traverse((obj) => {
        if ((obj as THREE.Mesh).isMesh) {
          const m = obj as THREE.Mesh;
          m.geometry?.dispose();
          if (Array.isArray(m.material)) {
            m.material.forEach((mat) => mat.dispose());
          } else {
            m.material?.dispose();
          }
        }
      });
      renderer.dispose();
    };
  }, [mode]);

  if (webglError) {
    return (
      <div className="w-full h-full min-h-[340px] flex flex-col items-center justify-center bg-[#0A1224] border border-slate-800 rounded-xl p-6 text-center">
        <Layers className="w-8 h-8 text-blue-400 mb-3" />
        <p className="font-display font-semibold text-slate-100">
          AgentFence Zero-Trust Gateway Architecture
        </p>
        <p className="text-xs text-slate-400 mt-1 max-w-md">
          AI Agents → AgentFence SDK → Identity &amp; RBAC/ABAC → Prompt Injection &amp; DLP → Risk Engine → Policy Decision → Protected Vaults &amp; Audit Ledger.
        </p>
      </div>
    );
  }

  return (
    <div
      data-testid="gateway-3d-viewport"
      className={`relative w-full overflow-hidden bg-[#060B17] ${
        mode === 'fullscreen'
          ? 'h-[calc(100vh-56px)]'
          : 'h-[380px] lg:h-[440px] rounded-xl border border-slate-800/90'
      }`}
    >
      {/* Dedicated isolated WebGL canvas container (zero sibling React churn inside) */}
      <div ref={mountRef} className="w-full h-full cursor-grab active:cursor-grabbing" />

      {/* Minimal top-left title overlay (solid rgba surface, zero backdrop-filter over WebGL) */}
      <div className="pointer-events-none absolute top-4 left-4 z-10 flex flex-col gap-1">
        <div className="inline-flex items-center gap-3 px-3.5 py-2 rounded-lg bg-[#0D1424]/92 border border-slate-800">
          <span className="font-display text-xs font-semibold text-slate-100 whitespace-nowrap">
            Zero-Trust 3D Gateway Topology
          </span>
          <span className="text-slate-600" aria-hidden="true">·</span>
          <span className="text-xs font-mono tabular-nums text-emerald-400 whitespace-nowrap">
            Allow {stats?.allowed ?? 0}
          </span>
          <span className="text-slate-600" aria-hidden="true">·</span>
          <span className="text-xs font-mono tabular-nums text-red-400 whitespace-nowrap">
            Block {stats?.blocked ?? 0}
          </span>
          <span className="text-slate-600" aria-hidden="true">·</span>
          <span className="text-xs font-mono tabular-nums text-amber-400 whitespace-nowrap">
            Hold {stats?.pending ?? 0}
          </span>
        </div>

        {selectedNode && (
          <div className="pointer-events-auto max-w-xs px-3.5 py-2.5 rounded-lg bg-[#0D1424]/95 border border-blue-500/40">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-blue-300">
                {selectedNode.type}
              </span>
              <button
                type="button"
                onClick={() => setSelectedNode(null)}
                aria-label="Dismiss inspected 3D node details"
                className="text-xs text-slate-400 hover:text-slate-100"
              >
                Close
              </button>
            </div>
            <p className="text-sm font-display font-semibold text-slate-100 mt-0.5">
              {selectedNode.title}
            </p>
            <p className="text-xs text-slate-400 mt-1 leading-relaxed">
              {selectedNode.detail}
            </p>
          </div>
        )}
      </div>

      {/* Collapsible Bottom Control Dock (<=15% viewport footprint, solid rgba surface) */}
      <div className="absolute bottom-4 left-1/2 -translate-x-1/2 z-10 w-[min(920px,94%)] flex flex-col items-center">
        <button
          type="button"
          onClick={() => setDockOpen((v) => !v)}
          className="inline-flex items-center gap-1.5 px-3 py-1 rounded-t-lg bg-[#0D1424]/95 border border-b-0 border-slate-800 text-xs font-medium text-slate-300 hover:text-white transition-colors whitespace-nowrap"
        >
          {dockOpen ? (
            <>
              <ChevronDown className="w-3.5 h-3.5" />
              Hide Controls
            </>
          ) : (
            <>
              <ChevronUp className="w-3.5 h-3.5" />
              Show Controls
            </>
          )}
        </button>

        {dockOpen && (
          <div className="w-full rounded-xl bg-[#0D1424]/95 border border-slate-800 px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
            {/* Exploded Security Layers Slider */}
            <label className="flex items-center gap-2.5 text-xs text-slate-300 shrink-0">
              <Layers className="w-3.5 h-3.5 text-blue-400" />
              <span className="whitespace-nowrap">Explode Layers</span>
              <input
                type="range"
                min={0}
                max={1}
                step={0.05}
                value={explodeFactor}
                onChange={(e) => setExplodeFactor(Number(e.target.value))}
                aria-label="Explode security engine layers"
                className="w-24 accent-blue-500 cursor-pointer"
              />
            </label>

            {/* Camera View Presets */}
            <div className="flex items-center gap-1 bg-[#060B17] p-1 rounded-lg border border-slate-800">
              {(Object.keys(CAMERA_PRESETS) as CameraPresetKey[]).map((key) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => applyCameraPreset(key)}
                  className={`px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                    activePreset === key
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-400 hover:text-slate-100'
                  }`}
                >
                  {CAMERA_PRESETS[key].label}
                </button>
              ))}
            </div>

            {/* Live Packet Flow Mode */}
            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                onClick={() => {
                  setTrafficMode('ALLOW');
                  onSimulateTraffic?.('ALLOW');
                }}
                className={`inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
                  trafficMode === 'ALLOW'
                    ? 'bg-emerald-500/20 border-emerald-500/50 text-emerald-300'
                    : 'bg-[#060B17] border-slate-800 text-slate-300 hover:text-white'
                }`}
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                Safe Flow
              </button>
              <button
                type="button"
                onClick={() => {
                  setTrafficMode('BLOCK');
                  onSimulateTraffic?.('BLOCK');
                }}
                className={`inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
                  trafficMode === 'BLOCK'
                    ? 'bg-red-500/20 border-red-500/50 text-red-300'
                    : 'bg-[#060B17] border-slate-800 text-slate-300 hover:text-white'
                }`}
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                Blocked Attack
              </button>
              <button
                type="button"
                onClick={() => {
                  setTrafficMode('APPROVAL');
                  onSimulateTraffic?.('APPROVAL');
                }}
                className={`inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap ${
                  trafficMode === 'APPROVAL'
                    ? 'bg-amber-500/20 border-amber-500/50 text-amber-300'
                    : 'bg-[#060B17] border-slate-800 text-slate-300 hover:text-white'
                }`}
              >
                <Clock className="w-3.5 h-3.5" />
                Approval Hold
              </button>
              {trafficMode !== 'MIXED' && (
                <button
                  type="button"
                  onClick={() => setTrafficMode('MIXED')}
                  aria-label="Reset traffic simulation to mixed mode"
                  className="p-1.5 rounded-md bg-[#060B17] border border-slate-800 text-slate-400 hover:text-white"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
