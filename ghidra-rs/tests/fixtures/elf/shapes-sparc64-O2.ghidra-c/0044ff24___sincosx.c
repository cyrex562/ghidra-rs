
/* WARNING: Removing unreachable block (ram,0x0045017c) */
/* WARNING: Removing unreachable block (ram,0x00450258) */
/* WARNING: Removing unreachable block (ram,0x0045032c) */
/* WARNING: Removing unreachable block (ram,0x004503f8) */
/* WARNING: Removing unreachable block (ram,0x004504cc) */
/* WARNING: Removing unreachable block (ram,0x00450598) */
/* WARNING: Removing unreachable block (ram,0x00450664) */
/* WARNING: Removing unreachable block (ram,0x0045072c) */
/* WARNING: Removing unreachable block (ram,0x00450800) */
/* WARNING: Removing unreachable block (ram,0x00450874) */
/* WARNING: Removing unreachable block (ram,0x0045012c) */
/* WARNING: Removing unreachable block (ram,0x00450018) */
/* WARNING: Removing unreachable block (ram,0x0044ff6c) */
/* WARNING: Removing unreachable block (ram,0x0044ff24) */
/* WARNING: Removing unreachable block (ram,0x00450048) */
/* WARNING: Removing unreachable block (ram,0x0044ffe0) */
/* WARNING: Removing unreachable block (ram,0x004500d0) */
/* WARNING: Removing unreachable block (ram,0x00450850) */
/* WARNING: Removing unreachable block (ram,0x0045078c) */
/* WARNING: Removing unreachable block (ram,0x004506c4) */
/* WARNING: Removing unreachable block (ram,0x004505fc) */
/* WARNING: Removing unreachable block (ram,0x00450530) */
/* WARNING: Removing unreachable block (ram,0x00450464) */
/* WARNING: Removing unreachable block (ram,0x00450390) */
/* WARNING: Removing unreachable block (ram,0x004502c4) */
/* WARNING: Removing unreachable block (ram,0x004501cc) */
/* WARNING: Removing unreachable block (ram,0x0044ffc8) */

undefined8 **** __sincosx(undefined8 ****local_res7ef,undefined8 ****param_2,ulonglong param_3)

{
  uint uVar1;
  undefined8 ****ppppuVar2;
  undefined8 ****local_res617;
  ushort local_res61f;
  undefined8 ****local_res627;
  ushort local_res62f;
  undefined8 *local_res637;
  undefined8 ****local_res63f;
  undefined8 local_res647;
  undefined8 ****local_res64f;
  ushort local_res657;
  undefined1 local_res65f [16];
  undefined8 local_res66f;
  undefined2 local_res677;
  undefined1 local_res679;
  undefined1 local_res67a;
  undefined1 local_res67b;
  undefined1 local_res67c;
  undefined1 local_res67d;
  undefined1 local_res67e;
  undefined1 local_res67f [16];
  undefined8 local_res68f;
  undefined2 local_res697;
  undefined1 local_res699;
  undefined1 local_res69a;
  undefined1 local_res69b;
  undefined1 local_res69c;
  undefined1 local_res69d;
  undefined1 local_res69e;
  undefined1 local_res69f [16];
  undefined8 local_res6af;
  undefined2 local_res6b7;
  undefined1 local_res6b9;
  undefined1 local_res6ba;
  undefined1 local_res6bb;
  undefined1 local_res6bc;
  undefined1 local_res6bd;
  undefined1 local_res6be;
  undefined1 local_res6bf [16];
  undefined8 local_res6cf;
  undefined2 local_res6d7;
  undefined1 local_res6d9;
  undefined1 local_res6da;
  undefined1 local_res6db;
  undefined1 local_res6dc;
  undefined1 local_res6dd;
  undefined1 local_res6de;
  undefined1 local_res6df [16];
  undefined8 local_res6ef;
  undefined2 local_res6f7;
  undefined1 local_res6f9;
  undefined1 local_res6fa;
  undefined1 local_res6fb;
  undefined1 local_res6fc;
  undefined1 local_res6fd;
  undefined1 local_res6fe;
  undefined1 local_res6ff [16];
  undefined8 local_res70f;
  undefined2 local_res717;
  undefined1 local_res719;
  undefined1 local_res71a;
  undefined1 local_res71b;
  undefined1 local_res71c;
  undefined1 local_res71d;
  undefined1 local_res71e;
  undefined1 local_res71f [16];
  undefined8 local_res72f;
  undefined2 local_res737;
  undefined1 local_res739;
  undefined1 local_res73a;
  undefined1 local_res73b;
  undefined1 local_res73c;
  undefined1 local_res73d;
  undefined1 local_res73e;
  undefined1 local_res73f [16];
  undefined8 local_res74f;
  undefined2 local_res757;
  undefined1 local_res759;
  undefined1 local_res75a;
  undefined1 local_res75b;
  undefined1 local_res75c;
  undefined1 local_res75d;
  undefined1 local_res75e;
  undefined8 local_res75f;
  undefined2 local_res767;
  undefined1 local_res769;
  undefined1 local_res76a;
  undefined1 local_res76b;
  undefined1 local_res76c;
  undefined1 local_res76d;
  undefined1 local_res76e;
  undefined8 ****local_res76f;
  undefined2 local_res777;
  undefined8 ****local_res77f;
  undefined8 local_res787;
  undefined8 local_res78f;
  undefined8 local_res797;
  undefined8 ****local_res79f;
  undefined8 local_res7a7;
  undefined8 local_res7af;
  undefined8 local_res7b7;
  undefined8 ****local_res7bf;
  ushort local_res7c7;
  undefined8 ****local_res7cf;
  undefined8 local_res7d7;
  undefined8 local_res7df;
  undefined8 local_res7e7;
  ushort local_res7f7;
  undefined8 *in_stack_000008bf;
  undefined8 *in_stack_000008c7;
  
  uVar1 = (uint)(param_3 & 0x7fff);
  local_res777 = (undefined2)param_3;
  local_res76f = param_2;
  if (uVar1 == 0x7fff) {
    __subxf3(&local_res617,param_2,param_3);
    param_3 = (ulonglong)local_res61f;
    local_res77f = local_res617;
  }
  else {
    ppppuVar2 = param_2;
    __lexf2(param_2,param_3 & 0x7fff);
    if ((uint)ppppuVar2 < 0x80000000) {
      ppppuVar2 = &local_res76f;
      FUN_004485cc(ppppuVar2,&local_res77f);
      local_res79f = local_res77f;
      local_res7a7 = local_res787;
      local_res7af = local_res78f;
      local_res7b7 = local_res797;
      FUN_004517a0(&local_res7bf,&local_res79f,&local_res7af,1);
      local_res7d7 = local_res787;
      local_res7cf = local_res77f;
      local_res7df = local_res78f;
      local_res7e7 = local_res797;
      FUN_00450d50(&local_res7ef,&local_res7cf,&local_res7df);
      uVar1 = (uint)ppppuVar2 & 3;
      local_res617 = local_res7bf;
      local_res77f = local_res7bf;
      if (uVar1 < 2) {
        if (((ulonglong)ppppuVar2 & 3) == 0) {
          param_3 = (ulonglong)local_res7c7;
          local_res77f = local_res7ef;
          local_res61f = local_res7f7;
        }
        else {
          param_3 = (ulonglong)local_res7f7;
          local_res61f = local_res7c7 ^ 0x8000;
          local_res617 = local_res7ef;
        }
      }
      else if (uVar1 == 2) {
        param_3 = (ulonglong)local_res7c7 ^ 0xffff8000;
        local_res61f = local_res7f7 ^ 0x8000;
        local_res77f = local_res7ef;
      }
      else {
        param_3 = (ulonglong)local_res7f7 ^ 0xffff8000;
        local_res617 = local_res7ef;
        local_res61f = local_res7c7;
      }
    }
    else if (uVar1 < 0x3fbf) {
      if (uVar1 == 0) {
        __mulxf3(&local_res63f,param_2,param_3);
        local_res77f = local_res63f;
        local_res787 = local_res647;
        local_res7ef = &local_res77f;
        local_res637 = &local_res7ef;
      }
      __addxf3(&local_res627,0x8000000000000000,0x3fff);
      local_res617 = param_2;
      local_res77f = local_res627;
      local_res61f = local_res62f;
    }
    else {
      __mulxf3(&local_res75f,param_2,param_3);
      __mulxf3(&local_res74f,local_res75f,local_res767,local_res769,local_res76a,local_res76b,
               local_res76c,local_res76d,local_res76e,param_2,param_3);
      __mulxf3(local_res73f,local_res75f,local_res767,local_res769,local_res76a,local_res76b,
               local_res76c,local_res76d,local_res76e,0xbc9b975059fb2000,0x3fce);
      __addxf3(&local_res72f,0xd72175e8d9700000,0xbfd6);
      __mulxf3(local_res71f,local_res75f,local_res767,local_res769,local_res76a,local_res76b,
               local_res76c,local_res76d,local_res76e,local_res72f,local_res737,local_res739,
               local_res73a,local_res73b,local_res73c,local_res73d,local_res73e);
      __addxf3(&local_res70f,0xb09215c8121da800,0x3fde);
      __mulxf3(local_res6ff,local_res75f,local_res767,local_res769,local_res76a,local_res76b,
               local_res76c,local_res76d,local_res76e,local_res70f,local_res717,local_res719,
               local_res71a,local_res71b,local_res71c,local_res71d,local_res71e);
      __addxf3(&local_res6ef,0xd7322b278b656800,0xbfe5);
      __mulxf3(local_res6df,local_res75f,local_res767,local_res769,local_res76a,local_res76b,
               local_res76c,local_res76d,local_res76e,local_res6ef,local_res6f7,local_res6f9,
               local_res6fa,local_res6fb,local_res6fc,local_res6fd,local_res6fe);
      __addxf3(&local_res6cf,0xb8ef1d2aab07b800,0x3fec);
      __mulxf3(local_res6bf,local_res75f,local_res767,local_res769,local_res76a,local_res76b,
               local_res76c,local_res76d,local_res76e,local_res6cf,local_res6d7,local_res6d9,
               local_res6da,local_res6db,local_res6dc,local_res6dd,local_res6de);
      __addxf3(&local_res6af,0xd00d00d00cfc0800,0xbff2);
      __mulxf3(local_res69f,local_res75f,local_res767,local_res769,local_res76a,local_res76b,
               local_res76c,local_res76d,local_res76e,local_res6af,local_res6b7,local_res6b9,
               local_res6ba,local_res6bb,local_res6bc,local_res6bd,local_res6be);
      __addxf3(&local_res68f,0x8888888888888800,0x3ff8);
      __mulxf3(local_res67f,local_res75f,local_res767,local_res769,local_res76a,local_res76b,
               local_res76c,local_res76d,local_res76e,local_res68f,local_res697,local_res699,
               local_res69a,local_res69b,local_res69c,local_res69d,local_res69e);
      __addxf3(&local_res66f,0xaaaaaaaaaaaaaaab,0xbffc);
      __mulxf3(local_res65f,local_res74f,local_res757,local_res759,local_res75a,local_res75b,
               local_res75c,local_res75d,local_res75e,local_res66f,local_res677,local_res679,
               local_res67a,local_res67b,local_res67c,local_res67d,local_res67e);
      __addxf3(&local_res64f,param_2,param_3);
      param_3 = (ulonglong)local_res657;
      FUN_00450d50(&local_res77f,&local_res76f,&_L__anon_973084257);
      local_res617 = local_res64f;
      local_res61f = local_res787._0_2_;
    }
  }
  *in_stack_000008bf = local_res617;
  *(short *)(in_stack_000008bf + 1) = (short)param_3;
  *in_stack_000008c7 = local_res77f;
  *(ushort *)(in_stack_000008c7 + 1) = local_res61f;
  return local_res617;
}

