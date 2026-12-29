/* The LUMEN film: one real-time 3D scene, driven by scrolling.
   A single value (s, in screens scrolled) moves camera, light, device and text. */
(async () => {
const root = document.body, stage = document.getElementById('stage'), film = document.getElementById('topo');
let THREE, RoomEnvironment, BGU;
try {
  [THREE, { RoomEnvironment }, BGU] = await Promise.all([
    import('three'), import('three/addons/environments/RoomEnvironment.js'), import('three/addons/utils/BufferGeometryUtils.js')]);
} catch (e) { root.classList.add('nogl'); return; }

const V = (x, y, z) => new THREE.Vector3(x, y, z);
const clamp = (v, a = 0, b = 1) => Math.min(b, Math.max(a, v));
const seg = (v, a, b) => clamp((v - a) / (b - a));
const sm = t => t * t * (3 - 2 * t);
const ss = (v, a, b) => sm(seg(v, a, b));
const lerp = (a, b, t) => a + (b - a) * t;
const reduce = matchMedia('(prefers-reduced-motion: reduce)');

let renderer;
try { renderer = new THREE.WebGLRenderer({ canvas: document.getElementById('gl'), antialias: true }); }
catch (e) { root.classList.add('nogl'); return; }
renderer.toneMapping = THREE.NeutralToneMapping;
renderer.shadowMap.enabled = true; renderer.shadowMap.type = THREE.PCFSoftShadowMap; renderer.shadowMap.autoUpdate = false;
const scene = new THREE.Scene(), cam = new THREE.PerspectiveCamera(40, 1, .04, 90);
const pm = new THREE.PMREMGenerator(renderer);
scene.environment = pm.fromScene(new RoomEnvironment(), .04).texture; scene.environmentIntensity = .32;
const NIGHT = new THREE.Color('#0C0D0C'), DAY = new THREE.Color('#F4F4F2');
scene.background = NIGHT.clone();
scene.add(new THREE.HemisphereLight(0xffffff, 0xf0f0ec, .75));
const sun = new THREE.DirectionalLight(0xffffff, 1.75);
sun.position.set(4.5, 6, 5); sun.target.position.set(-.5, 0, -1.5); sun.castShadow = true;
sun.shadow.mapSize.set(2048, 2048); sun.shadow.radius = 6; sun.shadow.bias = -.0006; sun.shadow.normalBias = .03;
Object.assign(sun.shadow.camera, { left: -6, right: 6, top: 6, bottom: -6, near: .5, far: 18 });
scene.add(sun, sun.target);

/* ---------- light: night computed in the shader, morning spreading out from the device ---------- */
const SHELF = .62, HOME = V(1.16, SHELF, -3.48), YAW = -.6, DS = .2;
const U = {
  uR: { value: 0 }, uO: { value: HOME.clone().setY(SHELF + .1) }, uTime: { value: 0 },
  uSrc: { value: [new THREE.Vector4(-1.5, 1.5, -3.75, 1.9), new THREE.Vector4(-1.85, .66, -1.2, .13), new THREE.Vector4(-1.1, .5, -.95, .05), new THREE.Vector4(1.2, .76, -3.42, 0)] },
  uCol: { value: [new THREE.Color(.86, .92, 1), new THREE.Color(.9, .94, 1), new THREE.Color(.9, .94, 1), new THREE.Color('#5BE3A0')] },
};
function patch(m, holes) {
  m.onBeforeCompile = sh => {
    Object.assign(sh.uniforms, U);
    sh.vertexShader = sh.vertexShader.replace('#include <common>', '#include <common>\nvarying vec3 vWp;varying vec3 vOp;')
      .replace('#include <project_vertex>', '#include <project_vertex>\nvWp=(modelMatrix*vec4(transformed,1.)).xyz;vOp=position;');
    sh.fragmentShader = sh.fragmentShader.replace('#include <common>', `#include <common>
      varying vec3 vWp; varying vec3 vOp; uniform float uR;
      float rb(vec2 p, vec2 b, float r){ vec2 q=abs(p)-b+r; return length(max(q,0.))+min(max(q.x,q.y),0.)-r; } uniform vec3 uO; uniform vec4 uSrc[4]; uniform vec3 uCol[4];
      float bx(vec2 p, vec2 a, vec2 b){ vec2 q=smoothstep(a-.06,a+.06,p)*(1.-smoothstep(b-.06,b+.06,p)); return q.x*q.y; }`)
      .replace('#include <color_fragment>', '#include <color_fragment>\n' + (holes || ''))
      .replace('#include <opaque_fragment>', `
      vec3 wn = inverseTransformDirection(normal, viewMatrix);
      vec3 al = mix(diffuseColor.rgb, vec3(.5), metalnessFactor*.6);
      float ext=smoothstep(3.7,4.1,vWp.z);
      vec3 nc = al*(vec3(.105,.112,.116)*ext*(.35+.65*max(dot(wn,normalize(vec3(-.45,.55,.8))),0.))+.011+.012*max(wn.y,0.)+.016*max(dot(wn,normalize(vec3(-.5,.5,.8))),0.));
      for(int i=0;i<4;i++){
        vec3 L=uSrc[i].xyz-vWp; float d2=dot(L,L);
        float nl=max(dot(wn,normalize(L)),0.);
        float o=1.;
        if(vWp.z>4.12){ float t=(4.12-uSrc[i].z)/(vWp.z-uSrc[i].z); vec2 h=mix(uSrc[i].xyz,vWp,t).xy;
          o=max(bx(h,vec2(-3.5,.9),vec2(-1.1,2.25)),bx(h,vec2(.65,0.),vec2(1.75,2.2)))*9.; }
        nc+=al*uCol[i]*uSrc[i].w*nl*o/(d2+.22);
      }
      float wd=distance(vWp,uO), wm=1.-smoothstep(uR-2.2,uR,wd);
      outgoingLight = mix(nc, outgoingLight, wm);
      #include <opaque_fragment>`);
  };
  m.customProgramCacheKey = () => 'lumen' + (holes ? 1 : 0);
  return m;
}
const mat = (c, r = .8, o = {}, holes) => patch(new THREE.MeshStandardMaterial({ color: c, roughness: r, ...o }), holes);
const M = {
  wall: mat('#EDEDEA', .95, { side: THREE.DoubleSide }), white: mat('#F7F7F5', .7), floor: mat('#CFCEC9', .8), wood: mat('#DAD8D2', .7),
  cloth: mat('#BDBDB8', 1), cloth2: mat('#D0D0CB', 1), dark: mat('#1B1C1C', .5), mid: mat('#8F908D', .8), roof: mat('#5C5E5D', .9),
  lawn: mat('#A9ABA6', 1), leaf: mat('#8B918A', .9), stone: mat('#D8D8D3', .9),
};
const room = new THREE.Group(); scene.add(room);
function add(geo, m, x, y, z, p = room, sh = true) { const o = new THREE.Mesh(geo, m); o.position.set(x, y, z); o.castShadow = sh; o.receiveShadow = true; p.add(o); return o; }

function rr(w, h, r) {
  const s = new THREE.Shape(), x = w / 2, y = h / 2; r = Math.min(r, x, y);
  s.moveTo(-x + r, -y); s.lineTo(x - r, -y); s.absarc(x - r, -y + r, r, -Math.PI / 2, 0); s.lineTo(x, y - r); s.absarc(x - r, y - r, r, 0, Math.PI / 2);
  s.lineTo(-x + r, y); s.absarc(-x + r, y - r, r, Math.PI / 2, Math.PI); s.lineTo(-x, -y + r); s.absarc(-x + r, -y + r, r, Math.PI, Math.PI * 1.5); return s;
}
/* rounded block: base at y=0, footprint w x d, height h */
function slab(w, h, d, r, b) {
  const g = new THREE.ExtrudeGeometry(rr(w - 2 * b, d - 2 * b, r - b), { depth: h - 2 * b, bevelThickness: b, bevelSize: b, bevelSegments: 6, curveSegments: 20 });
  g.rotateX(-Math.PI / 2); g.translate(0, b, 0); g.deleteAttribute('uv');
  return BGU.toCreasedNormals(BGU.mergeVertices(g, 1e-4), .7);
}
function flat(w, h, r) { // front face with UV 0..1
  const g = new THREE.ShapeGeometry(rr(w, h, r), 12), p = g.attributes.position, u = g.attributes.uv;
  for (let i = 0; i < p.count; i++) u.setXY(i, p.getX(i) / w + .5, p.getY(i) / h + .5);
  return g;
}
const box = (w, h, d) => new THREE.BoxGeometry(w, h, d);
function tex(w, h, draw) {
  const c = document.createElement('canvas'); c.width = w; c.height = h; const g = c.getContext('2d');
  const t = new THREE.CanvasTexture(c); t.colorSpace = THREE.SRGBColorSpace; t.anisotropy = 8;
  t.redraw = (...a) => { g.clearRect(0, 0, w, h); draw(g, w, h, ...a); t.needsUpdate = true; }; t.redraw(); return t;
}

/* ---------- the house ---------- */
{
  const s = new THREE.Shape([[-5, 0], [5, 0], [5, 3], [0, 6], [-5, 3]].map(p => new THREE.Vector2(...p)));
  const hole = (x0, y0, x1, y1) => s.holes.push(new THREE.Path([[x0, y0], [x0, y1], [x1, y1], [x1, y0]].map(p => new THREE.Vector2(...p))));
  hole(-3.5, .9, -1.1, 2.25); hole(.65, .001, 1.75, 2.2);
  add(new THREE.ExtrudeGeometry(s, { depth: .2, bevelEnabled: false }), M.wall, 0, 0, 3.92, room, false);
  for (const k of [-1, 1]) {
    const r = add(box(6.25, .16, 9), M.roof, k * 2.62, 4.55, 0, room, false); r.rotation.z = -k * Math.atan2(3, 5);
    add(box(.16, 3, 8.1), M.wall, k * 4.95, 1.5, 0, room, false);
  }
  add(box(10, 3.2, .16), M.wall, 0, 1.6, -4.08, room, false);
  add(box(10, .06, 8), M.wall, 0, 3.02, 0, room, false);
  add(box(10, .06, 8), M.floor, 0, -.03, 0, room, false);
  add(new THREE.PlaneGeometry(120, 120), M.lawn, 0, -.06, 0, room, false).rotation.x = -Math.PI / 2;
  for (let i = 0; i < 7; i++) add(slab(1.3, .05, .8, .08, .015), M.stone, 1.2, -.05, 4.9 + i * 1.15, room, false);
  for (const [x, w] of [[-2.3, 2.5]]) { add(box(w, .06, .3), M.white, x, .88, 4.02, room, false); add(box(.04, 1.35, .05), M.white, x, 1.57, 4, room, false); }
  const h = new THREE.Group(); h.position.set(.66, 0, 4); h.name = 'door'; room.add(h);
  add(box(1.08, 2.18, .05), M.dark, .54, 1.1, 0, h, false); add(new THREE.SphereGeometry(.035, 16, 12), M.white, .98, 1.02, .06, h, false);
  for (const [x, z, r] of [[-4.3, 5, .55], [-3.4, 5.2, .42], [3.2, 5, .5], [4.2, 5.3, .68]]) { const b = add(new THREE.SphereGeometry(r, 28, 20), M.leaf, x, r * .7, z, room, false); b.scale.y = .9; }
}
const door = room.getObjectByName('door');
/* sky: sits at infinity (follows the camera); gone once the camera enters the house */
const sky = new THREE.Group(), skyT = { value: 0 }, starPx = { value: 1 }; scene.add(sky);
{
  let r = 20261; const rnd = () => (r = (r * 16807) % 2147483647) / 2147483647, N = 1500, p = [], a = [];
  for (let i = 0; i < N; i++) {
    const az = (rnd() - .5) * 2.9, y = .015 + rnd() * .93, h = Math.sqrt(1 - y * y), m = rnd() ** 7; // m: a few bright stars, many faint ones
    p.push(Math.sin(az) * h * 70, y * 70, -Math.cos(az) * h * 70); a.push(1.3 + m * 2.4, .3 + .28 * rnd() + m * .5, rnd() * 6.283, .5 + rnd() * 1.3);
  }
  const g = new THREE.BufferGeometry(); g.setAttribute('position', new THREE.Float32BufferAttribute(p, 3)); g.setAttribute('a', new THREE.Float32BufferAttribute(a, 4));
  const o = new THREE.Points(g, new THREE.ShaderMaterial({ transparent: true, depthWrite: false, uniforms: { t: skyT, px: starPx },
    vertexShader: 'attribute vec4 a; uniform float t,px; varying float o; void main(){ gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.); gl_PointSize=(a.x+1.)*px; float w=sin(t*a.w+a.z)*.6+sin(t*a.w*1.73+a.z*2.1)*.4; o=a.y*(.72+.28*w)*smoothstep(0.,.12,position.y/70.); }',
    fragmentShader: 'varying float o; void main(){ float d=length(gl_PointCoord-.5)*2.; gl_FragColor=vec4(.93,.95,1.,o*(1.-smoothstep(.25,1.,d))); }' }));
  o.frustumCulled = false; o.renderOrder = -3; sky.add(o);
}
const moon = new THREE.Mesh(new THREE.PlaneGeometry(1, 1), new THREE.ShaderMaterial({ transparent: true, depthWrite: false,
  vertexShader: 'varying vec2 p; void main(){ p=(uv-.5)*2.; gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.); }',
  fragmentShader: `varying vec2 p;
    float h(vec2 v){ return fract(sin(dot(v,vec2(127.1,311.7)))*43758.5453); }
    float n(vec2 v){ vec2 i=floor(v),f=fract(v); f=f*f*(3.-2.*f); return mix(mix(h(i),h(i+vec2(1.,0.)),f.x),mix(h(i+vec2(0.,1.)),h(i+vec2(1.,1.)),f.x),f.y); }
    float fb(vec2 v){ return n(v)*.5+n(v*2.1+3.)*.27+n(v*4.3+7.)*.15+n(v*9.+1.)*.08; }
    void main(){
      vec2 q=p*6.; float d=length(q); // disc of radius 1, halo up to 6
      float gl=.17*exp(-max(d-1.,0.)*1.25)+.075*exp(-max(d-1.,0.)*.55); gl*=1.-smoothstep(4.,6.,d);
      vec3 nn=vec3(q,sqrt(max(0.,1.-d*d))); vec2 m=q/(1.+nn.z*.55)*2.6;
      float mar=smoothstep(.44,.62,fb(m+vec2(4.3,1.2))); float c=.93-.3*mar+.12*(fb(m*3.6)-.5);
      for(int i=0;i<9;i++){ float k=float(i); vec2 o=vec2(h(vec2(k,2.)),h(vec2(k,5.)))*1.5-.75; float R=.05+.09*h(vec2(k,9.)); float e=length(q-o)/R; c+=.03*(smoothstep(1.35,1.,e)-smoothstep(1.,.75,e))-.035*(1.-smoothstep(.3,1.,e)); }
      float l=smoothstep(-.12,.5,dot(nn,normalize(vec3(.62,.34,.62)))); // almost full
      vec3 body=vec3(.955,.96,.95)*c*(.07+.93*l)*(.82+.18*nn.z);
      float a=1.-smoothstep(.975,1.012,d);
      gl_FragColor=vec4(mix(vec3(.86,.9,.94),body,a),max(a,gl));
    }` }));
moon.renderOrder = -2; sky.add(moon);
/* living room */
add(slab(3.9, .03, 2.7, .1, .01), M.cloth2, -1.4, 0, -.75);
add(slab(4.5, .06, .55, .05, .015), M.wood, -.3, SHELF - .06, -3.6);
add(slab(4.4, .4, .5, .04, .015), M.white, -.3, SHELF - .46, -3.6);
for (const x of [-1.42, -.3, .8]) add(box(.008, .36, .01), M.mid, x, SHELF - .26, -3.345);
for (const x of [-2.3, 1.7]) add(box(.05, .17, .4), M.dark, x, .08, -3.6);
{ // sofa
  const g = new THREE.Group(); g.position.set(-1.5, 0, .95); room.add(g);
  add(slab(2.5, .34, .95, .12, .06), M.cloth, 0, .1, 0, g); add(slab(2.5, .74, .26, .12, .08), M.cloth, 0, .12, .42, g);
  for (const k of [-1, 1]) { add(slab(.24, .56, .95, .1, .07), M.cloth, k * 1.2, .1, 0, g); add(slab(1.02, .17, .72, .1, .06), M.cloth2, k * .53, .42, -.08, g); }
}
add(slab(1.5, .045, .72, .2, .015), M.wood, -1.5, .39, -1.05);
for (const [x, z] of [[-2.05, -1.25], [-.95, -1.25], [-2.05, -.85], [-.95, -.85]]) add(new THREE.CylinderGeometry(.022, .016, .39, 12), M.dark, x, .195, z);
{ // plant and lamp
  const p = new THREE.Group(); p.position.set(-3.6, 0, -3.2); room.add(p);
  add(new THREE.CylinderGeometry(.24, .18, .42, 32), M.white, 0, .21, 0, p);
  for (let i = 0; i < 13; i++) { const l = add(new THREE.SphereGeometry(.5, 16, 12), M.leaf, 0, .42, 0, p), a = i * 2.4, t = .25 + (i % 4) * .17; l.geometry = l.geometry.clone().scale(.17, 1, .03).translate(0, .48, 0); l.rotation.set(0, a, 0); l.rotateX(t); l.scale.setScalar(1.15 - (i % 3) * .2); }
  add(new THREE.CylinderGeometry(.17, .17, .03, 32), M.dark, 3.4, .015, -2.9); add(new THREE.CylinderGeometry(.012, .012, 1.6, 12), M.dark, 3.4, .8, -2.9);
  add(new THREE.CylinderGeometry(.15, .24, .32, 40, 1, true), M.wall, 3.4, 1.68, -2.9);
  add(box(.72, .95, .03), M.white, 2.85, 1.65, -3.98); add(box(.5, .7, .02), M.cloth2, 2.85, 1.65, -3.96);
}

{ // crucifix on the back wall, between the TV and the picture
  const g = new THREE.Group(); g.position.set(-.13, 1.86, -3.989); room.add(g);
  const lenho = mat('#75675A', .75), corpo = mat('#DEDBD3', .55);
  add(slab(.034, .46, .02, .004, .002), lenho, 0, -.27, 0, g);
  { const b = add(slab(.034, .27, .02, .004, .002), lenho, .135, .07, 0, g); b.rotation.z = Math.PI / 2; }
  add(box(.042, .017, .004), corpo, 0, .148, .012, g);
  const osso = (x1, y1, x2, y2, r, z = .02, z2 = z) => { const a = V(x1, y1, z), d = V(x2, y2, z2).sub(a), o = add(new THREE.CapsuleGeometry(r, d.length(), 6, 14), corpo, 0, 0, 0, g); o.position.copy(a).addScaledVector(d, .5); o.quaternion.setFromUnitVectors(V(0, 1, 0), d.normalize()); return o; };
  for (const k of [-1, 1]) { osso(k * .016, .04, k * .112, .071, .0052, .02, .016); osso(k * .009, -.052, k * .008 + .007, -.115, .0085, .02, .029); osso(k * .008 + .007, -.115, k * .003, -.185, .0062, .029, .018); }
  osso(0, .03, 0, -.03, .0165); osso(-.009, -.048, .009, -.046, .0155);
  { const c = add(new THREE.SphereGeometry(.0145, 20, 16), corpo, .007, .073, .026, g); c.scale.set(.88, 1.15, .95); c.rotation.z = -.35; }
}

/* ---------- screens ---------- */
const calm = tex(640, 360, (g, w, h) => {
  g.fillStyle = '#E9EAE7'; g.fillRect(0, 0, w, h); g.strokeStyle = '#141414'; g.lineWidth = 9; g.beginPath(); g.arc(w / 2, h / 2, 46, 0, 7); g.stroke(); g.fillStyle = '#141414'; g.beginPath(); g.arc(w / 2, h / 2, 17, 0, 7); g.fill();
});
const screens = [];
function screen(w, h, r, cols, sd, px, py, pz, parent) {
  const m = new THREE.ShaderMaterial({
    uniforms: { ...U, map: { value: calm }, cols: { value: new THREE.Vector2(cols, cols * h / w) }, sd: { value: sd }, asp: { value: w / h } },
    vertexShader: 'varying vec2 vu;varying vec3 wp;void main(){vu=uv;wp=(modelMatrix*vec4(position,1.)).xyz;gl_Position=projectionMatrix*viewMatrix*vec4(wp,1.);}',
    fragmentShader: `varying vec2 vu;varying vec3 wp;uniform sampler2D map;uniform vec2 cols;uniform float sd,uTime,uR,asp;uniform vec3 uO;
      float h(vec2 p){return fract(sin(dot(p,vec2(41.3,289.1)))*43758.5);}
      void main(){
        vec2 g=vec2(vu.x*cols.x,vu.y*cols.y+uTime*.22), id=floor(g), f=fract(g);
        vec2 q=abs(f-.5)-.36; float e=1.-smoothstep(0.,.05,length(max(q,0.))-.06);
        float a=h(id+sd), t=uTime*.35+a*6.; float b=mix(h(id+floor(t)+sd),h(id+floor(t)+1.+sd),smoothstep(.7,1.,fract(t)));
        float grad=.65+.35*sin(f.y*3.+f.x*2.+a*9.);
        vec3 n=mix(vec3(.035,.04,.045),vec3(.80,.87,.95)*(.12+.85*b*b)*grad,e);
        vec2 c=vu-.5; if(asp<1.) c.y/=asp*1.777; c.x*=max(1.,asp/1.777)*(asp<1.?.56:1.);
        vec3 d=texture2D(map,asp<1.?vec2(c.x*.95+.5,(vu.y-.5)/asp*.53+.5):c+.5).rgb*.92;
        float m=1.-smoothstep(uR-.8,uR,distance(wp,uO));
        gl_FragColor=vec4(mix(n,d,m),1.);
        #include <colorspace_fragment>
      }`,
  });
  const o = new THREE.Mesh(flat(w, h, r), m); o.position.set(px, py, pz); parent.add(o); screens.push(o); return o;
}
const anchors = [];
const mark = (name, x, y, z) => anchors.push({ name, p: V(x, y, z) });
add(box(1.72, 1, .05), M.dark, -1.5, 1.62, -3.93); screen(1.66, .94, .015, 6, 1, -1.5, 1.62, -3.9, room); mark('LUMEN', 1.17, SHELF + .06, -3.48); anchors[0].lift = 8; mark('TV', -1.9, 2.12, -3.9);
{ // laptop, tablet and phone on the table
  const g = new THREE.Group(); g.position.set(-1.85, .437, -1.08); g.rotation.y = .22; room.add(g);
  add(slab(.44, .018, .3, .02, .006), M.mid, 0, 0, 0, g); const l = new THREE.Group(); l.position.set(0, .018, .15); g.add(l);
  const lid = new THREE.Group(); lid.position.set(0, .015, -.145); lid.rotation.x = -.3; g.add(lid);
  add(box(.44, .29, .012), M.mid, 0, .145, 0, lid); screen(.41, .26, .008, 4, 5, 0, .147, .008, lid);
  const t = new THREE.Group(); t.position.set(-1.32, .437, -1.12); t.rotation.set(-1.08, .1, .06); room.add(t);
  add(box(.19, .26, .01), M.dark, 0, .13, 0, t); screen(.176, .245, .01, 3, 9, 0, .13, .007, t);
  const c = new THREE.Group(); c.position.set(-.98, .447, -.95); c.rotation.set(-1.35, 0, -.25); room.add(c);
  add(box(.082, .165, .009), M.dark, 0, 0, 0, c); screen(.075, .155, .01, 2, 12, 0, 0, .006, c);
  mark('Notebook', -1.9, .76, -1.1); anchors.at(-1).lift = 64; mark("Tablet", -1.32, .56, -1.2); anchors.at(-1).lift = 30; mark('Celular', -.95, .46, -.95);
}
add(slab(.34, .065, .26, .03, .01), M.dark, -.42, SHELF, -3.55); add(box(.05, .008, .005), M.white, -.42, SHELF + .035, -3.418); mark('Videogame', -.42, SHELF + .08, -3.5);
add(new THREE.CylinderGeometry(.075, .085, .2, 40), M.cloth, -2.3, SHELF + .1, -3.55); add(new THREE.CylinderGeometry(.07, .075, .015, 40), M.dark, -2.3, SHELF + .205, -3.55); mark('Caixa de som', -2.3, SHELF + .24, -3.5);
{ // router
  const g = new THREE.Group(); g.position.set(1.52, SHELF, -3.52); room.add(g);
  g.scale.setScalar(.84); add(slab(.27, .045, .18, .03, .01), M.dark, 0, 0, 0, g);
  for (const x of [-.1, .1]) add(new THREE.CylinderGeometry(.007, .009, .2, 12), M.dark, x, .13, -.07, g);
  for (let i = 0; i < 4; i++) { const l = new THREE.Mesh(new THREE.CircleGeometry(.0035, 12), new THREE.MeshBasicMaterial({ color: '#C9CBC8' })); l.position.set(-.04 + i * .025, .024, .0912); g.add(l); }
}
add(slab(.09, .13, .012, .006, .004), M.white, 1.24, .8, -3.99);
const cable = (pts, r, m) => { const g = new THREE.TubeGeometry(new THREE.CatmullRomCurve3(pts), 90, r, 10); const o = add(g, m, 0, 0, 0); o.full = g.index.count; return o; };
const eth = cable([V(1.46, SHELF + .025, -3.6), V(1.4, SHELF + .014, -3.6), V(1.365, SHELF + .007, -3.5), V(1.34, SHELF + .007, -3.41), V(1.305, SHELF + .018, -3.385), V(1.25, SHELF + .0235, -3.418)], .0055, M.mid);
const pwr = cable([V(1.24, .86, -3.97), V(1.24, .85, -3.93), V(1.25, .73, -3.88), V(1.3, SHELF + .01, -3.72), V(1.345, SHELF + .008, -3.52), V(1.32, SHELF + .035, -3.4), V(1.25, SHELF + .0525, -3.418)], .0042, M.mid);
/* connectors: arrive and plug into the port side */
const PORT = V(Math.cos(YAW), 0, -Math.sin(YAW));
const plug = (l, h, w, y) => { const o = add(slab(l, h, w, Math.min(h, w) * .3, .0015), M.mid, 0, 0, 0); o.rotation.y = YAW; o.base = HOME.clone().addScaledVector(PORT, .5 * DS + l / 2 - .004).setY(SHELF + y - h / 2); return o; };
const plugE = plug(.034, .022, .028, .0235), plugU = plug(.028, .012, .022, .0525);

/* ---------- the device: case v1, 84 x 44 x 25 mm, modelled in mm; 1 unit = 84 mm ---------- */
const dev = new THREE.Group(), body = new THREE.Group(), mm = new THREE.Group(); mm.scale.setScalar(1 / 84); body.add(mm); dev.add(body); scene.add(dev);
const dm = (c, r, o, h) => { const m = mat(c, r, o, h); m.envMap = scene.environment; m.envMapIntensity = .55; return m; };
const P = {};
const part = n => { const g = new THREE.Group(); mm.add(g); return P[n] = g; };
const dadd = (g, m, x, y, z, p) => { const o = add(g, m, x, y, z, p, false); o.receiveShadow = false; return o; };
/* holes in the body, in mm: x = length (ports at +x), z = width */
const chipTx = [];
function chipTex(a, b) { return tex(256, 256, (g, w) => { g.fillStyle = '#fff'; g.textAlign = 'center'; g.font = '500 42px "JetBrains Mono",monospace'; g.fillText(a, w / 2, 122); g.font = '400 28px "JetBrains Mono",monospace'; g.fillText(b, w / 2, 166); }); }
const HOLES = `
  vec3 o=vOp; float hd=9.;
  if(o.x>39.){
    hd=min(hd,rb(vec2(o.z,o.y-6.05),vec2(8.2,6.65),.5));
    hd=min(hd,rb(vec2(o.z,o.y-16.3),vec2(6.5,3.3),2.6));
    hd=min(hd,rb(vec2(abs(o.z)-10.5,o.y-7.5),vec2(.75,5.),.75));
    hd=min(hd,rb(vec2(abs(o.z)-13.1,o.y-7.5),vec2(.7,5.),.7));
  }
  if(abs(o.z)>20.) hd=min(hd,length(vec2(o.x-28.,o.y-13.))-1.1);
  if(o.y>20.) hd=min(hd,rb(vec2(o.x-28.,o.z),vec2(8.1,1.6),1.6));
  if(hd<0.||o.y<.02) discard;
  diffuseColor.rgb*=mix(.6,1.,smoothstep(0.,.4,hd));
  if(!gl_FrontFacing) diffuseColor.rgb*=.1;`;
const WHITE = '#F8F8F6', GRAPH = '#232524';
/* engraving: shadow only, no color */
function engrave(txt, w, h, px, sp) {
  const t = tex(Math.round(w * px), Math.round(h * px), (g, W, H) => {
    g.font = `600 ${H * .8}px "Inter Tight",Inter,sans-serif`; g.letterSpacing = H * sp + 'px'; g.textAlign = 'center'; g.textBaseline = 'middle';
    const x = W / 2 + H * sp / 2, y = H * .54; g.fillStyle = 'rgba(20,22,21,.62)'; g.fillText(txt, x, y);
    g.globalCompositeOperation = 'destination-out'; g.fillStyle = 'rgba(0,0,0,.62)'; g.fillText(txt, x + H * .025, y + H * .045); g.globalCompositeOperation = 'source-over';
  });
  chipTx.push(t); const o = new THREE.Mesh(new THREE.PlaneGeometry(w, h), new THREE.MeshBasicMaterial({ map: t, transparent: true, depthWrite: false })); o.renderOrder = 4; return o;
}
part('body'); P.body.position.y = 3; dadd(slab(84, 22, 44, 8, 1.6), dm(WHITE, .85, { side: THREE.DoubleSide }, HOLES), 0, 0, 0, P.body);
{ const l = engrave('LUMEN', 46, 12, 22, .1); l.rotation.x = -Math.PI / 2; l.position.set(-11, 22.04, 0); P.body.add(l);
  const a = engrave('RESET', 12, 3.4, 40, .06); a.position.set(28, 8.6, 22.04); P.body.add(a);
  const b = engrave('PIN', 9, 3.4, 40, .06); b.rotation.y = Math.PI; b.position.set(28, 8.6, -22.04); P.body.add(b); }
const core = new THREE.Mesh(box(79, 19, 39), dm('#161817', 1)); core.position.y = 10.4; P.body.add(core);
part('light'); P.light.position.set(28, 19.2, 0);
const ringM = new THREE.MeshBasicMaterial({ color: '#101511', toneMapped: false }), OFF = new THREE.Color('#2a2f2c'), LO = new THREE.Color('#3FBF82'), HI = new THREE.Color('#5BE3A0');
P.light.add(new THREE.Mesh(slab(16, 5.95, 3, 1.5, .25), ringM));
{ const f = new THREE.Mesh(slab(19, 1.1, 5.6, 2, .3), dm('#E3EEE7', .5, { transparent: true, opacity: .8 })); f.position.y = 1; P.light.add(f); }
/* Waveshare ESP32-S3-ETH board, 73 x 21 mm: RJ45 below, USB-C above, at the same end */
function makeBoard() {
  const g = new THREE.Group(), T = 17.3, metal = dm('#C9CBC8', .32, { metalness: .75 }), black = dm('#111211', .5), gold = dm('#B9A878', .4, { metalness: .5 });
  dadd(slab(73, 1.6, 21, 1.2, .2), dm('#1A573C', .55), 4.5, 15.7, 0, g);
  dadd(box(21, 13.1, 16), metal, 30.4, 9.1, 0, g); dadd(box(.3, 8.6, 11.8), dm('#0A0B0A', .7), 40.95, 8.4, 0, g);
  for (let i = 0; i < 8; i++) dadd(box(.35, .5, .7), gold, 41, 11.6, -3.6 + i * 1.02, g);
  dadd(slab(7.6, 3.2, 9, 1.4, .5), metal, 37.6, T, 0, g); dadd(box(.3, 1.5, 6.6), dm('#0A0B0A', .7), 41.35, T + 1.6, 0, g);
  dadd(box(25.5, .8, 18), black, -18.5, T + .4, 0, g); dadd(slab(18.5, 2.5, 16.4, .8, .25), metal, -15.6, T + .8, 0, g);
  const label = (a, b, w, x, y, z, c) => { const t = chipTex(a, b); chipTx.push(t); const o = new THREE.Mesh(new THREE.PlaneGeometry(w, w), new THREE.MeshBasicMaterial({ map: t, transparent: true, color: c })); o.rotation.x = -Math.PI / 2; o.position.set(x, y, z); o.renderOrder = 4; g.add(o); };
  label('ESP32-S3', 'N16R8', 15.5, -15.6, T + 3.34, 0, '#2a2c2a');
  dadd(slab(7, 1.3, 7, .4, .15), black, 6, T, 0, g); label('W5500', 'ETHERNET', 7, 6, T + 1.34, 0, '#ffffff');
  dadd(slab(5, 1.6, 5, .5, .15), dm('#F2F2EF', .5), 26, T, 0, g); const led = new THREE.Mesh(new THREE.CircleGeometry(1.7, 24), ringM); led.rotation.x = -Math.PI / 2; led.position.set(26, T + 1.65, 0); g.add(led);
  for (const k of [-1, 1]) { for (let i = 0; i < 22; i++) dadd(box(1.3, .12, 1.5), gold, -28 + i * 2.54, T + .02, k * 9.3, g); dadd(slab(3, 1.8, 3.6, .4, .15), metal, 28, T, k * 7, g); dadd(new THREE.CylinderGeometry(.8, .8, .6, 16), black, 28, T + 2, k * 7, g); }
  for (let i = 0; i < 14; i++) dadd(box(1.6, .7, .9), dm(i % 3 ? '#B9A98F' : '#2b2c2b', .5), 11.5 + (i % 7) * 1.9, T + .35, i < 7 ? -4.6 : 4.6, g);
  return g;
}
part('board'); P.board.add(makeBoard());
/* graphite base with cradle and clips */
part('base');
{ const m = dm(GRAPH, .75); dadd(slab(80, 2.3, 40, 6.5, .5), m, 0, 0, 0, P.base);
  for (const k of [-1, 1]) {
    dadd(box(48, 5, 1.6), m, -7, 4.6, k * 10.2, P.base);
    for (const x of [-26, 12]) { dadd(box(6, 16, 1.7), m, x, 10, k * 11.7, P.base); const c = dadd(box(6, 1.5, 1.7), m, x, 17.9, k * 11.1, P.base); c.rotation.x = k * .35; }
    for (const x of [-22, 22]) dadd(slab(9, 4.2, 1.6, .5, .2), m, x, 2, k * 18.4, P.base);
  }
  for (const x of [-30, -6]) dadd(box(2, 13.4, 14), m, x, 8.9, 0, P.base);
}
const REST = Object.fromEntries(Object.entries(P).map(([k, g]) => [k, g.position.clone()]));
const BLOWN = { body: V(0, 70, 0), light: V(28, 43, 0), board: V(0, 8, 0), base: V(0, -26, 0) };

const radial = (stops, w = 256) => tex(w, w, (g) => { const r = g.createRadialGradient(w / 2, w / 2, 0, w / 2, w / 2, w / 2); stops.forEach(([a, c]) => r.addColorStop(a, c)); g.fillStyle = r; g.fillRect(0, 0, w, w); });
const halo = new THREE.Mesh(new THREE.PlaneGeometry(48, 34), new THREE.MeshBasicMaterial({ map: radial([[0, 'rgba(91,227,160,.95)'], [.35, 'rgba(91,227,160,.4)'], [.7, 'rgba(91,227,160,.08)'], [1, 'rgba(91,227,160,0)']]), transparent: true, depthWrite: false, toneMapped: false }));
halo.rotation.x = -Math.PI / 2; halo.position.set(28, 22.02, 0); halo.renderOrder = 3; P.body.add(halo);
const mkShadow = () => { const o = new THREE.Mesh(new THREE.PlaneGeometry(1.5, 1), new THREE.MeshBasicMaterial({ map: shTex, transparent: true, depthWrite: false })); o.rotation.x = -Math.PI / 2; o.renderOrder = 2; return o; };
const shTex = radial([[0, 'rgba(20,20,20,.5)'], [.4, 'rgba(20,20,20,.28)'], [1, 'rgba(20,20,20,0)']]);
const devSh = mkShadow(); devSh.position.y = .003; devSh.scale.y = .85; body.add(devSh);

/* loose board and plan, in the showcase */
const solo = new THREE.Group(); { const b = makeBoard(); b.scale.setScalar(1 / 84); b.position.set(-4.5 / 84, -.12, 0); solo.add(b); } { const s = mkShadow(); s.position.y = -.1; s.scale.set(.62, .4, 1); solo.add(s); } scene.add(solo);
const plan = new THREE.Group(); scene.add(plan);
{ const g = new THREE.Group(); g.rotation.x = -.16; plan.add(g); dadd(slab(.62, .03, .82, .06, .01).rotateX(Math.PI / 2), dm('#FBFBFA', .5), 0, .41, 0, g);
  const t = tex(560, 760, (g, w, h) => { g.fillStyle = '#141414'; g.font = '600 52px "Inter Tight",Inter,sans-serif'; g.fillText(LUMEN.t('Sua semana'), 44, 92); g.strokeStyle = '#D9D9D5'; g.lineWidth = 3; for (let i = 0; i < 4; i++) { g.beginPath(); g.moveTo(44, 190 + i * 84); g.lineTo(w - 44, 190 + i * 84); g.stroke(); } [.5, .72, .44, .6, .34, .26, .18].forEach((v, i) => { g.beginPath(); g.roundRect(56 + i * 66, 442 - v * 300, 40, v * 300, 8); g.fill(); }); g.fillStyle = '#C4C4BF'; [[1, 540], [.72, 590], [.86, 640]].forEach(([a, y]) => { g.beginPath(); g.roundRect(44, y, (w - 88) * a, 16, 8); g.fill(); }); });
  chipTx.push(t); const o = new THREE.Mesh(new THREE.PlaneGeometry(.56, .76), new THREE.MeshBasicMaterial({ map: t, transparent: true })); o.position.set(0, .41, .032); o.renderOrder = 4; g.add(o); const s = mkShadow(); s.position.y = -.01; s.scale.set(.6, .5, 1); plan.add(s); }

/* phone that scans the QR code */
const fone = new THREE.Group(); scene.add(fone);
dadd(slab(.086, .009, .176, .014, .003).rotateX(Math.PI / 2), dm('#151615', .3), 0, 0, 0, fone);
let foneScan = true;
const foneT = tex(320, 672, (g, w, h) => {
  if (foneScan) { // phone camera aimed at the label under the base
    g.fillStyle = '#0F1010'; g.fillRect(0, 0, w, h); g.fillStyle = '#343735'; g.beginPath(); g.roundRect(-70, 150, 460, 330, 54); g.fill();
    g.fillStyle = '#fff'; g.beginPath(); g.roundRect(68, 222, 184, 184, 12); g.fill(); LUMEN.qr(g, 82, 236, 156);
    g.strokeStyle = '#fff'; g.lineWidth = 6; g.lineCap = 'round'; for (const [a, b] of [[1, 1], [-1, 1], [1, -1], [-1, -1]]) { const x = 160 - a * 116, y = 314 - b * 116; g.beginPath(); g.moveTo(x, y + b * 40); g.lineTo(x, y); g.lineTo(x + a * 40, y); g.stroke(); }
    g.fillStyle = '#fff'; g.textAlign = 'center'; g.font = '600 32px "Inter Tight",Inter,sans-serif'; g.fillText(LUMEN.t('Aponte para o QR'), w / 2, 556); return;
  }
  g.fillStyle = '#F4F4F2'; g.fillRect(0, 0, w, h); g.fillStyle = '#141414'; g.textAlign = 'center'; g.font = '600 38px "Inter Tight",Inter,sans-serif'; g.fillText(LUMEN.t('Crie seu PIN'), w / 2, 150); for (let i = 0; i < 4; i++) { g.beginPath(); g.arc(85 + i * 50, 214, 10, 0, 7); i < 3 ? g.fill() : (g.lineWidth = 3, g.stroke()); } g.font = '500 34px Inter,sans-serif'; '123456789'.split('').forEach((n, i) => g.fillText(n, 80 + (i % 3) * 80, 330 + Math.floor(i / 3) * 84)); });
chipTx.push(foneT); { const o = new THREE.Mesh(flat(.079, .166, .011), new THREE.MeshBasicMaterial({ map: foneT, toneMapped: false, color: '#dcdcda' })); o.position.set(0, 0, .0098); fone.add(o); }

/* veil: the room turns into a bright studio behind the device */
const veil = new THREE.Mesh(new THREE.PlaneGeometry(8, 8), new THREE.MeshBasicMaterial({ color: DAY, transparent: true, toneMapped: false, depthWrite: false })); veil.renderOrder = 1; scene.add(veil);

document.fonts.ready.then(async () => { await Promise.all(['500 40px "JetBrains Mono"', '600 40px "Inter Tight"'].map(f => document.fonts.load(f))).catch(() => {}); chipTx.forEach(t => t.redraw()); });

/* ---------- camera: a single take ---------- */
const WIDE = [ // position, target, fov
  [[-4.4, 1.3, 16.5], [-3.6, 2.4, 4], 42], [[1.2, 1.5, 6.6], [.9, 1.4, 0], 46], [[1.75, 1.6, 2.7], [.1, 1.12, -3], 50],
  [[1.0, 1.13, -2.46], [1.0, .665, -3.45], 35], [[3.4, 2.3, 3.2], [-1.75, .95, -2.2], 50], [[1.16, 1.1, -2.3], [1.16, .74, -3.5], 38]];
const TALL = [
  [[-.2, 1.7, 24], [-.2, 1.6, 4], 44], [[1.2, 1.5, 7.2], [1.0, 1.35, 0], 62], [[1.5, 1.6, 3.4], [-.75, 1.35, -3], 62],
  [[1.32, 1.3, -2.12], [1.32, .57, -3.45], 52], [[1.6, 2.6, 3.75], [-1.05, 1.25, -2.6], 66], [[1.16, 1.1, -2.3], [1.16, .74, -3.5], 42]];
let path;
function buildPath(tall) { const K = tall ? TALL : WIDE; path = { p: new THREE.CatmullRomCurve3(K.map(k => V(...k[0]))), l: new THREE.CatmullRomCurve3(K.map(k => V(...k[1]))), f: K.map(k => k[2]), n: K.length - 1 }; }
/* camera time per screen scrolled; almost still where there is text to read */
const T = [[0, 0], [.55, .06], [1.75, 1], [2.45, 1.95], [3.15, 2.05], [4, 2.96], [5.6, 3.04], [6.7, 3.96], [7.6, 4.04], [8.6, 5], [13, 5]];
const slope = (() => { const n = T.length, d = [], m = []; for (let i = 0; i < n - 1; i++) d.push((T[i + 1][1] - T[i][1]) / (T[i + 1][0] - T[i][0])); m[0] = d[0]; m[n - 1] = 0; for (let i = 1; i < n - 1; i++) m[i] = d[i - 1] * d[i] <= 0 ? 0 : 2 / (1 / d[i - 1] + 1 / d[i]); return m; })();
function camT(s) { let i = 0; while (i < T.length - 2 && s > T[i + 1][0]) i++; const h = T[i + 1][0] - T[i][0], t = clamp((s - T[i][0]) / h), a = t * t, b = a * t; return (2 * b - 3 * a + 1) * T[i][1] + (b - 2 * a + t) * h * slope[i] + (3 * a - 2 * b) * T[i + 1][1] + (b - a) * h * slope[i + 1]; }

/* ---------- text ---------- */
const scs = [...document.querySelectorAll('.sc')].map(el => ({ el, w: el.dataset.w.split(' ').map(Number) }));
const show = (el, o) => { el.style.opacity = o.toFixed(3); el.style.visibility = o > .01 ? 'visible' : 'hidden'; };
const steps = [...document.querySelectorAll('#steps li')], shade = document.getElementById('shade');
const mk = (par, cls, html) => { const e = document.createElement('div'); e.className = cls; e.innerHTML = html; document.getElementById(par).append(e); return e; };
const txt4 = document.querySelector('.s4');
anchors.forEach(a => a.el = mk('tags', a.name === 'LUMEN' ? 'tag me' : 'tag', a.name));
const parts = [['body', 41, 12, -14, 'Corpo', 'Branco fosco, sem parafuso nem cola'], ["light", 9, 1.5, 0, 'Luz', 'Barra translúcida que mostra o status'], ['board', 41, 16.5, -9, 'Placa', 'ESP32-S3-ETH, comprada em loja<br>16 MB flash e Ethernet W5500'], ['base', 39, 1.5, -14, 'Base', 'Berço com garras, encaixe por clique.<br>Etiqueta com QR code embaixo']]
  .map(([k, x, y, z, t, d]) => ({ k, at: V(x, y, z), el: mk('parts', 'part', `<i></i><span><b>${t}</b><small>${d}</small></span>`) }));
for (const id of ['tags', 'parts']) LUMEN.apply(document.getElementById(id));
LUMEN.on.push(() => chipTx.forEach(t => t.redraw()));
const slots = Object.fromEntries([...document.querySelectorAll('.slot')].map(e => [e.dataset.slot, e]));

let W = 0, H = 0, tall = false;
function size() {
  W = stage.clientWidth; H = stage.clientHeight; tall = W <= 820 || W / H < .95;
  renderer.setPixelRatio(Math.min(devicePixelRatio || 1, W < 820 ? 1.75 : 2)); renderer.setSize(W, H, false);
  cam.aspect = W / H; buildPath(tall); starPx.value = renderer.getPixelRatio();
  { // the moon rises at a point of the first frame away from the title and the roof
    const K = (tall ? TALL : WIDE)[0], c = new THREE.PerspectiveCamera(K[2], W / H, .1, 90); c.position.set(...K[0]); c.lookAt(...K[1]); c.updateMatrixWorld();
    const d = V((tall ? .79 : .285) * 2 - 1, 1 - 2 * (tall ? .175 : .27), .5).unproject(c).sub(c.position).normalize(), px = tall ? 58 : clamp(H * .125, 70, 130);
    moon.position.copy(d).multiplyScalar(60); moon.lookAt(0, 0, 0); moon.scale.setScalar(6 * px * 2 * 60 * Math.tan(K[2] * Math.PI / 360) / H);
  } renderer.shadowMap.needsUpdate = true;
}
new ResizeObserver(size).observe(stage); size();

const fw = V(), rt = V(), up = V(), q = new THREE.Quaternion(), q2 = new THREE.Quaternion(), e3 = new THREE.Euler(), a3 = V(), look = V();
const DIST = .85;
/* places an object at a point on the screen, with its width in px */
function onScreen(px, py, wpx, out) { const k = 2 * DIST * Math.tan(cam.fov * Math.PI / 360) / H; out.pos.copy(cam.position).addScaledVector(fw, DIST).addScaledVector(rt, (px - W / 2) * k).addScaledVector(up, (H / 2 - py) * k); out.s = wpx * k; }
const proj = (v) => { a3.copy(v).project(cam); return [(a3.x + 1) / 2 * W, (1 - a3.y) / 2 * H, a3.z]; };
const A = { pos: V(), s: 1 }, B = { pos: V(), s: 1 };
const slotRect = n => { const r = slots[n].getBoundingClientRect(), t = stage.getBoundingClientRect(); return [r.left - t.left + r.width / 2, r.top - t.top + r.height / 2, r.width, r.height]; };

let s = scrollY / H, last = performance.now(), first = true;
function frame(now) {
  requestAnimationFrame(frame);
  const dt = Math.min(100, now - last); last = now;
  const goal = clamp(-film.getBoundingClientRect().top / H, 0, 12.4);
  s = reduce.matches || first ? goal : s + (goal - s) * (1 - Math.exp(-dt / 120)); first = false;
  if (film.getBoundingClientRect().bottom < 0 || document.hidden) return;
  const time = reduce.matches ? 3 : now / 1000, breath = reduce.matches ? 1 : .5 + .5 * Math.sin(time * 1.55);
  U.uTime.value = time;

  // camera
  const t = camT(s), i = Math.min(path.n - 1, Math.floor(t));
  path.p.getPoint(t / path.n, cam.position); path.l.getPoint(t / path.n, look);
  cam.fov = lerp(path.f[i], path.f[i + 1], sm(clamp(t - i))); cam.updateProjectionMatrix(); cam.lookAt(look); cam.updateMatrixWorld();
  cam.matrixWorld.extractBasis(rt, up, fw); fw.negate();
  sky.visible = s < 2; sky.position.copy(cam.position); skyT.value = time;
  door.rotation.y = ss(s, .7, 1.5) * 1.75;

  // power, cables, morning
  const on = ss(s, 4.75, 4.95), dawn = seg(s, 5.6, 6.9), R = dawn <= 0 ? 0 : dawn * dawn * 13 + dawn * 1.2;
  U.uR.value = s > 7.95 ? 99 : R;
  const cut = (c, k) => c.geometry.setDrawRange(0, Math.floor(c.full * k / 60) * 60);
  cut(eth, ss(s, 4, 4.3)); cut(pwr, ss(s, 4.4, 4.7));
  for (const [p, a] of [[plugE, 4.24], [plugU, 4.64]]) { const j = ss(s, a, a + .1); p.visible = j > 0; p.position.copy(p.base).addScaledVector(PORT, (1 - j) * .05); }
  U.uSrc.value[0].w = 1.9 * (.9 + .1 * Math.sin(time * 1.7) * Math.sin(time * .9)); U.uSrc.value[3].w = on * (.0035 + .0025 * breath);
  scene.background.copy(NIGHT).lerp(DAY, ss(s, 6, 6.9));
  ringM.color.copy(OFF).lerp(HI.clone().lerp(LO, 1 - breath), on);
  halo.material.opacity = on * (1 - ss(s, 10.85, 11.1)) * (.6 + .4 * breath) * (1 - ss(s, 8.9, 9.1) * (1 - ss(s, 10.85, 11.05)));

  // studio
  const k = ss(s, 7.95, 8.6), blow = ss(s, 8.9, 9.45) * (1 - ss(s, 10.5, 11)), land = ss(s, 10.75, 11.45), v = ss(s, 8.35, 8.8);
  const vao = ss(s, 11, 11.45), abre = Math.max(blow, vao * .24); // the showcase has only the case: ajar, light off, no board
  veil.visible = v > .001; veil.material.opacity = v; veil.position.copy(cam.position).addScaledVector(fw, 1.32); veil.quaternion.copy(cam.quaternion);
  room.visible = v < .999;
  dev.position.copy(HOME); dev.quaternion.setFromAxisAngle(a3.set(0, 1, 0), YAW); let ds = DS;
  if (k > 0) {
    const big = tall ? Math.min(.5 * W, .34 * H) : Math.min(.3 * W, .47 * H);
    onScreen(tall ? .33 * W : .5 * W, tall ? .64 * H : .53 * H, big, A);
    const r = slotRect('device'); onScreen(r[0], r[1], Math.min(r[2] * .9, r[3] * lerp(1.35, 1.02, vao)), B);
    A.pos.lerp(B.pos, land); A.s = lerp(A.s, B.s, land);
    q.setFromEuler(e3.set(lerp(.44, .56, land), lerp(-.62, -.58, land), 0)).premultiply(cam.quaternion);
    dev.position.lerp(A.pos, k); ds = lerp(ds, A.s, k); dev.quaternion.slerp(q, k);
  }
  dev.scale.setScalar(ds);
  for (const n in P) P[n].position.lerpVectors(REST[n], BLOWN[n], abre);
  P.board.visible = s < 11;
  body.position.y = -(12.5 * k + 20 * abre) / 84; devSh.material.opacity = lerp(on * .3 + .3, .55, k) * (1 - blow);

  core.visible = blow > .2 || vao > .05;

  // showcase
  solo.visible = plan.visible = land > .01;
  if (land > .01) for (const [o, n, w, cy, yaw, pit, rat] of [[solo, 'board', .87, 0, -.5, .7, 1.5], [plan, 'plan', .62, .41, -.3, .1, .72]]) {
    const r = slotRect(n), wpx = Math.min(r[2] * .72, r[3] * rat); onScreen(r[0] + (1 - land) * (o === solo ? -.4 : .4) * W, r[1], wpx, B);
    q2.setFromEuler(e3.set(pit, yaw, 0)).premultiply(cam.quaternion); o.quaternion.copy(q2); o.scale.setScalar(B.s / w);
    o.position.copy(B.pos).addScaledVector(a3.set(0, 1, 0).applyQuaternion(q2), -cy * B.s / w);
  }
  // phone
  if (foneScan !== s < 5.3) { foneScan = !foneScan; foneT.redraw(); }
  const fk = ss(s, 4.95, 5.2) * (1 - ss(s, 5.5, 5.8)); fone.visible = fk > .001;
  if (tall) fone.position.set(1.47, SHELF - .43 + .3 * fk, -3.1); else fone.position.set(.9, SHELF - .22 + .3 * fk, -3.22);
  fone.rotation.set(-.14, .22, .06 * (1 - fk));

  renderer.render(scene, cam);

  // text
  const lit = s > 6.35; root.classList.toggle('night', s < 6.52 && !root.classList.contains('past'));
  for (const { el, w } of scs) { const o = ss(s, w[0], w[1]) * (1 - ss(s, w[2], w[3])); show(el, o); el.style.transform = `translateY(${((1 - ss(s, w[0], w[1])) * 26 - ss(s, w[2], w[3]) * 26).toFixed(1)}px)`; el.classList.toggle('lit', lit); }
  [4, 4.4, 4.95].forEach((a, i) => steps[i].classList.toggle('on', s > a));
  const sd = 1 - ss(s, 5.6, 6.2), s4 = ss(s, 6.5, 6.85) * (1 - ss(s, 7.6, 7.9));
  shade.style.background = sd > 0 ? (tall ? `linear-gradient(rgba(12,13,12,${.82 * ss(s, 1.9, 2.4) * sd}) 12%,transparent 48%,transparent 60%,rgba(12,13,12,${.85 * sd}) 88%)` : s < 1.6 ? `linear-gradient(transparent 40%,rgba(12,13,12,${.8 * (1 - ss(s, .5, 1.4))}))` : s < 3.6 ? `linear-gradient(270deg,rgba(12,13,12,${.8 * ss(s, 2.1, 2.5) * (1 - ss(s, 3.1, 3.5))}),transparent 55%)` : `linear-gradient(90deg,rgba(12,13,12,${.78 * ss(s, 3.7, 4) * sd}),transparent 55%)`)
    : s4 > 0 ? (tall ? `linear-gradient(rgba(244,244,242,${.9 * s4}) 22%,transparent 46%)` : `linear-gradient(90deg,rgba(244,244,242,${.88 * s4}),transparent 48%)`) : 'none';
  const top = ss(s, 5.6, 5.9) * (1 - ss(s, 6.45, 6.62)), bg = shade.style.background;
  if (top > 0) shade.style.background = `linear-gradient(rgba(12,13,12,${.88 * top}),rgba(12,13,12,${.6 * top}) 72px,transparent 190px)` + (bg && !bg.startsWith('none') ? ',' + bg : '');
  const teto = tall && s > 6.7 && s < 7.9 ? txt4.offsetTop + txt4.offsetHeight + 4 : 0; // on phones, labels do not cover the text
  anchors.forEach((a, i) => { const o = ss(s, 6.75 + i * .05, 6.9 + i * .05) * (1 - ss(s, 7.6, 7.85)); const [x, y] = proj(a.p); show(a.el, x > 24 && x < W - 24 && y - (a.lift || 0) - 40 > teto ? o : 0); if (o > 0) { a.el.style.setProperty('--l', (tall ? 12 : 18) + (a.lift || 0) + 'px'); a.el.style.transform = `translate(${x.toFixed(1)}px,${(y - (tall ? 12 : 18) - (a.lift || 0)).toFixed(1)}px) translate(-50%,-100%)`; } });
  const col = tall ? .62 * W : .695 * W;
  parts.forEach((p, i) => { const o = ss(s, 9.15 + i * .07, 9.4 + i * .07) * (1 - ss(s, 10.35, 10.55)); show(p.el, o); if (o > 0) { const [x, y] = proj(P[p.k].localToWorld(look.copy(p.at))); const l = Math.max(8, col - x); p.el.style.transform = `translate(${x.toFixed(1)}px,${y.toFixed(1)}px) translateY(-50%)`; p.el.firstChild.style.width = l + 'px'; p.el.firstChild.style.transform = `scaleX(${o})`; } });
}
renderer.shadowMap.needsUpdate = true;
requestAnimationFrame(frame);
window.__film = () => s;
})();
