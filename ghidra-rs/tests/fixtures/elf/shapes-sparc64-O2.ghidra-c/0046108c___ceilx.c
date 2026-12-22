
/* WARNING: Removing unreachable block (ram,0x00461200) */
/* WARNING: Removing unreachable block (ram,0x00461290) */
/* WARNING: Removing unreachable block (ram,0x0046114c) */
/* WARNING: Removing unreachable block (ram,0x0046136c) */
/* WARNING: Removing unreachable block (ram,0x00461410) */
/* WARNING: Removing unreachable block (ram,0x0046108c) */
/* WARNING: Removing unreachable block (ram,0x004613ac) */
/* WARNING: Removing unreachable block (ram,0x004611a0) */
/* WARNING: Removing unreachable block (ram,0x00461110) */
/* WARNING: Removing unreachable block (ram,0x0046123c) */
/* WARNING: Removing unreachable block (ram,0x004610bc) */

undefined8 * __ceilx(undefined8 local_res7ef,undefined8 *param_2,undefined8 param_3,ushort param_4)

{
  int iVar1;
  undefined8 uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  undefined8 local_res757;
  undefined2 local_res75f;
  undefined8 local_res767;
  ushort local_res76f;
  undefined1 local_res771;
  undefined1 local_res772;
  undefined1 local_res773;
  undefined1 local_res774;
  undefined1 local_res775;
  undefined1 local_res776;
  undefined8 local_res777;
  undefined2 local_res77f;
  byte local_res781;
  byte local_res782;
  byte local_res783;
  byte local_res784;
  byte local_res785;
  byte local_res786;
  undefined8 local_res787;
  undefined2 local_res78f;
  undefined1 local_res791;
  undefined1 local_res792;
  undefined1 local_res793;
  undefined1 local_res794;
  undefined1 local_res795;
  undefined1 local_res796;
  undefined8 local_res797;
  undefined2 local_res79f;
  undefined1 local_res7a1;
  undefined1 local_res7a2;
  undefined1 local_res7a3;
  undefined1 local_res7a4;
  undefined1 local_res7a5;
  undefined1 local_res7a6;
  undefined8 local_res7a7;
  undefined2 local_res7af;
  byte local_res7b1;
  byte local_res7b2;
  byte local_res7b3;
  byte local_res7b4;
  byte local_res7b5;
  byte local_res7b6;
  undefined8 local_res7b7;
  undefined2 local_res7bf;
  undefined1 local_res7c1;
  undefined1 local_res7c2;
  undefined1 local_res7c3;
  undefined1 local_res7c4;
  undefined1 local_res7c5;
  undefined1 local_res7c6;
  undefined8 local_res7c7;
  undefined2 local_res7cf;
  undefined1 local_res7d1;
  undefined1 local_res7d2;
  undefined1 local_res7d3;
  undefined1 local_res7d4;
  undefined1 local_res7d5;
  undefined1 local_res7d6;
  
  iVar1 = (int)(short)param_4;
  uVar7 = (ulonglong)iVar1;
  if ((param_4 & 0x7fff) < 0x403e) {
    uVar2 = param_3;
    __lexf2(param_3,uVar7);
    if ((int)uVar2 != 0) {
      if (iVar1 < 0) {
        __subxf3(&local_res7c7,param_3,uVar7);
        __addxf3(&local_res7b7,local_res7c7,local_res7cf,local_res7d1,local_res7d2,local_res7d3,
                 local_res7d4,local_res7d5,local_res7d6,0x8000000000000000,0x403e);
        __subxf3(&local_res7a7,local_res7b7,local_res7bf,local_res7c1,local_res7c2,local_res7c3,
                 local_res7c4,local_res7c5,local_res7c6,param_3,uVar7,param_2,param_2,param_2,
                 param_2,param_2,param_2);
        uVar2 = local_res7a7;
        local_res77f = local_res7af;
        local_res781 = local_res7b1;
        local_res782 = local_res7b2;
        local_res786 = local_res7b6;
        local_res785 = local_res7b5;
        local_res784 = local_res7b4;
        local_res783 = local_res7b3;
      }
      else {
        __addxf3(&local_res797,param_3,uVar7);
        __subxf3(&local_res787,local_res797,local_res79f,local_res7a1,local_res7a2,local_res7a3,
                 local_res7a4,local_res7a5,local_res7a6,0x8000000000000000,0x403e);
        __subxf3(&local_res777,local_res787,local_res78f,local_res791,local_res792,local_res793,
                 local_res794,local_res795,local_res796,param_3,uVar7,param_2,param_2,param_2,
                 param_2,param_2,param_2);
        uVar2 = local_res777;
      }
      uVar9 = (ulonglong)local_res783;
      uVar8 = (ulonglong)local_res784;
      uVar6 = (ulonglong)local_res785;
      uVar5 = (ulonglong)local_res786;
      uVar4 = (ulonglong)local_res782;
      uVar3 = (ulonglong)local_res781;
      if ((param_4 & 0x7fff) < 0x3fff) {
        param_3 = 0;
        uVar7 = 0xffff8000;
        if (-1 < iVar1) {
          uVar7 = 0x3fff;
          param_3 = 0x8000000000000000;
        }
      }
      else {
        __lexf2(uVar2,local_res77f,uVar3,uVar4,uVar9,uVar8,uVar6,uVar5,0,0);
        __addxf3(&local_res767,param_3,uVar7);
        uVar7 = (ulonglong)local_res76f;
        param_3 = local_res767;
        if (0x7fffffff < (uint)uVar2) {
          __addxf3(&local_res757,local_res767,uVar7,local_res771,local_res772,local_res773,
                   local_res774,local_res775,local_res776,0x8000000000000000,0x3fff,uVar3,uVar4,
                   uVar9,uVar8,uVar6,uVar5);
          *(undefined2 *)(param_2 + 1) = local_res75f;
          *param_2 = local_res757;
          return param_2;
        }
      }
    }
  }
  *(short *)(param_2 + 1) = (short)uVar7;
  *param_2 = param_3;
  return param_2;
}

