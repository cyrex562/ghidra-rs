
/* WARNING: Removing unreachable block (ram,0x0045691c) */
/* WARNING: Removing unreachable block (ram,0x00456970) */
/* WARNING: Removing unreachable block (ram,0x00456a40) */
/* WARNING: Removing unreachable block (ram,0x004569d8) */
/* WARNING: Removing unreachable block (ram,0x00456ab0) */
/* WARNING: Removing unreachable block (ram,0x00456ba0) */
/* WARNING: Removing unreachable block (ram,0x00456c6c) */
/* WARNING: Removing unreachable block (ram,0x00456d38) */
/* WARNING: Removing unreachable block (ram,0x00456e04) */
/* WARNING: Removing unreachable block (ram,0x00456ed0) */
/* WARNING: Removing unreachable block (ram,0x00456f98) */
/* WARNING: Removing unreachable block (ram,0x00457060) */
/* WARNING: Removing unreachable block (ram,0x00457120) */
/* WARNING: Removing unreachable block (ram,0x00456884) */
/* WARNING: Removing unreachable block (ram,0x004570d0) */
/* WARNING: Removing unreachable block (ram,0x00457000) */
/* WARNING: Removing unreachable block (ram,0x00456f38) */
/* WARNING: Removing unreachable block (ram,0x00456e6c) */
/* WARNING: Removing unreachable block (ram,0x00456da0) */
/* WARNING: Removing unreachable block (ram,0x00456cd4) */
/* WARNING: Removing unreachable block (ram,0x00456c08) */
/* WARNING: Removing unreachable block (ram,0x00456b38) */
/* WARNING: Removing unreachable block (ram,0x00456a60) */
/* WARNING: Removing unreachable block (ram,0x00457218) */
/* WARNING: Removing unreachable block (ram,0x004571b8) */
/* WARNING: Removing unreachable block (ram,0x0045716c) */
/* WARNING: Removing unreachable block (ram,0x00456900) */
/* WARNING: Removing unreachable block (ram,0x004568b4) */

undefined8 *
__sinx(undefined8 local_res7ef,undefined8 *param_2,undefined8 param_3,ulonglong param_4)

{
  uint uVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  undefined2 uVar4;
  undefined8 local_res647;
  undefined2 local_res64f;
  undefined1 local_res65f [16];
  undefined1 local_res66f [16];
  undefined8 local_res67f;
  undefined2 local_res687;
  undefined1 local_res68f [16];
  undefined8 local_res69f;
  undefined2 local_res6a7;
  undefined1 local_res6a9;
  undefined1 local_res6aa;
  undefined1 local_res6ab;
  undefined1 local_res6ac;
  undefined1 local_res6ad;
  undefined1 local_res6ae;
  undefined1 local_res6af [16];
  undefined8 local_res6bf;
  undefined2 local_res6c7;
  undefined1 local_res6c9;
  undefined1 local_res6ca;
  undefined1 local_res6cb;
  undefined1 local_res6cc;
  undefined1 local_res6cd;
  undefined1 local_res6ce;
  undefined1 local_res6cf [16];
  undefined8 local_res6df;
  undefined2 local_res6e7;
  undefined1 local_res6e9;
  undefined1 local_res6ea;
  undefined1 local_res6eb;
  undefined1 local_res6ec;
  undefined1 local_res6ed;
  undefined1 local_res6ee;
  undefined1 local_res6ef [16];
  undefined8 local_res6ff;
  undefined2 local_res707;
  undefined1 local_res709;
  undefined1 local_res70a;
  undefined1 local_res70b;
  undefined1 local_res70c;
  undefined1 local_res70d;
  undefined1 local_res70e;
  undefined1 local_res70f [16];
  undefined8 local_res71f;
  undefined2 local_res727;
  undefined1 local_res729;
  undefined1 local_res72a;
  undefined1 local_res72b;
  undefined1 local_res72c;
  undefined1 local_res72d;
  undefined1 local_res72e;
  undefined1 local_res72f [16];
  undefined8 local_res73f;
  undefined2 local_res747;
  undefined1 local_res749;
  undefined1 local_res74a;
  undefined1 local_res74b;
  undefined1 local_res74c;
  undefined1 local_res74d;
  undefined1 local_res74e;
  undefined1 local_res74f [16];
  undefined8 local_res75f;
  undefined2 local_res767;
  undefined1 local_res769;
  undefined1 local_res76a;
  undefined1 local_res76b;
  undefined1 local_res76c;
  undefined1 local_res76d;
  undefined1 local_res76e;
  undefined1 local_res76f [16];
  undefined8 local_res77f;
  undefined2 local_res787;
  undefined1 local_res789;
  undefined1 local_res78a;
  undefined1 local_res78b;
  undefined1 local_res78c;
  undefined1 local_res78d;
  undefined1 local_res78e;
  undefined8 local_res78f;
  undefined2 local_res797;
  undefined1 local_res799;
  undefined1 local_res79a;
  undefined1 local_res79b;
  undefined1 local_res79c;
  undefined1 local_res79d;
  undefined1 local_res79e;
  undefined8 local_res79f;
  undefined2 local_res7a7;
  undefined8 local_res7af;
  undefined8 local_res7b7;
  undefined8 local_res7bf;
  undefined8 local_res7c7;
  undefined8 local_res7cf;
  undefined8 local_res7d7;
  undefined8 local_res7df;
  undefined8 local_res7e7;
  ushort local_res7f7;
  
  uVar1 = (uint)(param_4 & 0x7fff);
  uVar4 = (undefined2)param_4;
  local_res79f = param_3;
  local_res7a7 = uVar4;
  if (uVar1 == 0x7fff) {
    __subxf3(&local_res647,param_3,param_4);
    *(undefined2 *)(param_2 + 1) = local_res64f;
    *param_2 = local_res647;
    return param_2;
  }
  uVar2 = param_3;
  __lexf2(param_3,param_4 & 0x7fff);
  if (0x7fffffff < (uint)uVar2) {
    if (0x3fde < uVar1) {
      __mulxf3(&local_res78f,param_3,param_4);
      __mulxf3(&local_res77f,local_res78f,local_res797,local_res799,local_res79a,local_res79b,
               local_res79c,local_res79d,local_res79e,param_3,param_4);
      __mulxf3(local_res76f,local_res78f,local_res797,local_res799,local_res79a,local_res79b,
               local_res79c,local_res79d,local_res79e,0xbc9b975059fb2000,0x3fce);
      __addxf3(&local_res75f,0xd72175e8d9700000,0xbfd6);
      __mulxf3(local_res74f,local_res78f,local_res797,local_res799,local_res79a,local_res79b,
               local_res79c,local_res79d,local_res79e,local_res75f,local_res767,local_res769,
               local_res76a,local_res76b,local_res76c,local_res76d,local_res76e);
      __addxf3(&local_res73f,0xb09215c8121da800,0x3fde);
      __mulxf3(local_res72f,local_res78f,local_res797,local_res799,local_res79a,local_res79b,
               local_res79c,local_res79d,local_res79e,local_res73f,local_res747,local_res749,
               local_res74a,local_res74b,local_res74c,local_res74d,local_res74e);
      __addxf3(&local_res71f,0xd7322b278b656800,0xbfe5);
      __mulxf3(local_res70f,local_res78f,local_res797,local_res799,local_res79a,local_res79b,
               local_res79c,local_res79d,local_res79e,local_res71f,local_res727,local_res729,
               local_res72a,local_res72b,local_res72c,local_res72d,local_res72e);
      __addxf3(&local_res6ff,0xb8ef1d2aab07b800,0x3fec);
      __mulxf3(local_res6ef,local_res78f,local_res797,local_res799,local_res79a,local_res79b,
               local_res79c,local_res79d,local_res79e,local_res6ff,local_res707,local_res709,
               local_res70a,local_res70b,local_res70c,local_res70d,local_res70e);
      __addxf3(&local_res6df,0xd00d00d00cfc0800,0xbff2);
      __mulxf3(local_res6cf,local_res78f,local_res797,local_res799,local_res79a,local_res79b,
               local_res79c,local_res79d,local_res79e,local_res6df,local_res6e7,local_res6e9,
               local_res6ea,local_res6eb,local_res6ec,local_res6ed,local_res6ee);
      __addxf3(&local_res6bf,0x8888888888888800,0x3ff8);
      __mulxf3(local_res6af,local_res78f,local_res797,local_res799,local_res79a,local_res79b,
               local_res79c,local_res79d,local_res79e,local_res6bf,local_res6c7,local_res6c9,
               local_res6ca,local_res6cb,local_res6cc,local_res6cd,local_res6ce);
      __addxf3(&local_res69f,0xaaaaaaaaaaaaaaab,0xbffc);
      __mulxf3(local_res68f,local_res77f,local_res787,local_res789,local_res78a,local_res78b,
               local_res78c,local_res78d,local_res78e,local_res69f,local_res6a7,local_res6a9,
               local_res6aa,local_res6ab,local_res6ac,local_res6ad,local_res6ae);
      __addxf3(&local_res67f,param_3,param_4);
      *(undefined2 *)(param_2 + 1) = local_res687;
      *param_2 = local_res67f;
      return param_2;
    }
    if (uVar1 == 0) {
      __mulxf3(local_res65f,param_3,param_4);
    }
    else {
      __addxf3(local_res66f,param_3,param_4);
    }
    *(undefined2 *)(param_2 + 1) = uVar4;
    *param_2 = param_3;
    return param_2;
  }
  puVar3 = &local_res79f;
  FUN_004485cc(puVar3,&local_res7af);
  uVar1 = (uint)puVar3 & 3;
  if (uVar1 < 2) {
    if (((ulonglong)puVar3 & 3) == 0) {
      local_res7d7 = local_res7b7;
      local_res7cf = local_res7af;
      local_res7df = local_res7bf;
      local_res7e7 = local_res7c7;
      FUN_004517a0(&local_res7ef,&local_res7cf,&local_res7df,1);
    }
    else {
      local_res7d7 = local_res7b7;
      local_res7cf = local_res7af;
      local_res7df = local_res7bf;
      local_res7e7 = local_res7c7;
      FUN_00450d50(&local_res7ef,&local_res7cf,&local_res7df);
    }
    *(ushort *)(param_2 + 1) = local_res7f7;
    *param_2 = local_res7ef;
    return param_2;
  }
  if (uVar1 == 2) {
    local_res7d7 = local_res7b7;
    local_res7cf = local_res7af;
    local_res7df = local_res7bf;
    local_res7e7 = local_res7c7;
    FUN_004517a0(&local_res7ef,&local_res7cf,&local_res7df,1);
  }
  else {
    local_res7d7 = local_res7b7;
    local_res7cf = local_res7af;
    local_res7df = local_res7bf;
    local_res7e7 = local_res7c7;
    FUN_00450d50(&local_res7ef,&local_res7cf,&local_res7df);
  }
  *(ushort *)(param_2 + 1) = local_res7f7 ^ 0x8000;
  *param_2 = local_res7ef;
  return param_2;
}

