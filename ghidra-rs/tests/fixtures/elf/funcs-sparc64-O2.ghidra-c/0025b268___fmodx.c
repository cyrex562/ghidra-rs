
/* WARNING: Removing unreachable block (ram,0x0025b2c8) */
/* WARNING: Removing unreachable block (ram,0x0025b3cc) */
/* WARNING: Removing unreachable block (ram,0x0025b4e8) */
/* WARNING: Removing unreachable block (ram,0x0025b534) */
/* WARNING: Removing unreachable block (ram,0x0025b594) */
/* WARNING: Removing unreachable block (ram,0x0025b5f8) */
/* WARNING: Removing unreachable block (ram,0x0025b6b4) */
/* WARNING: Removing unreachable block (ram,0x0025b268) */
/* WARNING: Removing unreachable block (ram,0x0025b5c4) */
/* WARNING: Removing unreachable block (ram,0x0025b5a0) */
/* WARNING: Removing unreachable block (ram,0x0025b554) */
/* WARNING: Removing unreachable block (ram,0x0025b528) */
/* WARNING: Removing unreachable block (ram,0x0025b434) */
/* WARNING: Removing unreachable block (ram,0x0025b37c) */
/* WARNING: Removing unreachable block (ram,0x0025b288) */

ulonglong * __fmodx(ulonglong local_res7ef,ulonglong *param_2,ulonglong param_3,ulonglong param_4)

{
  ushort uVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulonglong uVar4;
  int iVar5;
  ulonglong uVar6;
  ushort uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  bool bVar10;
  ulonglong local_res79f;
  undefined2 local_res7a7;
  undefined8 local_res7af;
  undefined2 local_res7b7;
  undefined1 local_res7b9;
  undefined1 local_res7ba;
  undefined1 local_res7bb;
  undefined1 local_res7bc;
  undefined1 local_res7bd;
  undefined1 local_res7be;
  undefined8 local_res7bf;
  undefined2 local_res7c7;
  undefined1 local_res7c9;
  undefined1 local_res7ca;
  undefined1 local_res7cb;
  undefined1 local_res7cc;
  undefined1 local_res7cd;
  undefined1 local_res7ce;
  ulonglong local_res7cf;
  undefined2 local_res7d7;
  ulonglong local_res7df;
  undefined2 local_res7e7;
  undefined2 local_res7f7;
  ulonglong in_stack_000008c7;
  undefined1 uStack00000000000008d3;
  
  uVar1 = *(ushort *)((ulonglong)&uStack00000000000008d3 | 2);
  uVar8 = (ulonglong)uVar1;
  uVar4 = in_stack_000008c7;
  __lexf2(in_stack_000008c7,uVar8);
  if ((int)uVar4 == 0) {
LAB_0025b354:
    __mulxf3(&local_res7bf,param_3,param_4);
    __mulxf3(&local_res7af,param_3,param_4);
    __divxf3(&local_res79f,local_res7bf,local_res7c7,local_res7c9,local_res7ca,local_res7cb,
             local_res7cc,local_res7cd,local_res7ce,local_res7af,local_res7b7,local_res7b9,
             local_res7ba,local_res7bb,local_res7bc,local_res7bd,local_res7be);
    *(undefined2 *)(param_2 + 1) = local_res7a7;
    *param_2 = local_res79f;
    return param_2;
  }
  uVar4 = in_stack_000008c7;
  __lexf2(in_stack_000008c7,uVar8);
  if ((int)uVar4 != 0) goto LAB_0025b354;
  uVar4 = param_4 & 0x7fff;
  if ((int)uVar4 == 0x7fff) goto LAB_0025b354;
  uVar2 = param_4 & 0x7fff;
  uVar6 = uVar8 & 0x7fff;
  bVar10 = uVar2 <= uVar6;
  if (uVar6 == uVar2) {
    bVar10 = param_3 <= in_stack_000008c7;
  }
  uVar7 = (ushort)param_4;
  if (bVar10) {
    if (in_stack_000008c7 == param_3 && uVar6 == uVar2) {
      __mulxf3(&local_res7ef,0,0);
      *(undefined2 *)(param_2 + 1) = local_res7f7;
      *param_2 = local_res7ef;
      return param_2;
    }
    *(ushort *)(param_2 + 1) = uVar7;
    *param_2 = param_3;
    return param_2;
  }
  uVar8 = uVar8 & 0x7fff;
  iVar5 = (int)uVar8;
  if ((int)uVar4 == 0) {
    uVar9 = uVar2 << 0x30 | param_3 >> 0x10;
    uVar2 = uVar9;
    __clzdi2();
    lVar3 = 0;
    __clzdi2();
    uVar4 = lVar3 + 0x40;
    if (uVar9 != 0) {
      uVar4 = uVar2;
    }
    uVar4 = uVar4 + 0x70 & 0x7f;
    __ashlti3(0,param_3,uVar4);
    uVar4 = 1 - uVar4;
    if (iVar5 == 0) goto LAB_0025b570;
LAB_0025b340:
    if ((int)uVar4 <= iVar5) {
LAB_0025b618:
      uVar8 = uVar4;
      uVar2 = 0;
      goto LAB_0025b61c;
    }
  }
  else {
    if (iVar5 != 0) goto LAB_0025b340;
LAB_0025b570:
    if (in_stack_000008c7 == 0 && (uVar1 & 0x7fff) == 0) {
      uVar8 = 0x50;
    }
    else {
      uVar6 = uVar6 << 0x30 | in_stack_000008c7 >> 0x10;
      uVar2 = uVar6;
      __clzdi2();
      lVar3 = 0;
      __clzdi2();
      uVar8 = lVar3 + 0x40;
      if (uVar6 != 0) {
        uVar8 = uVar2;
      }
    }
    uVar8 = uVar8 + 0x70 & 0x7f;
    __ashlti3(0,in_stack_000008c7,uVar8);
    uVar8 = 1 - uVar8;
    if ((int)uVar4 <= (int)uVar8) goto LAB_0025b618;
  }
  uVar2 = 0;
  do {
    while( true ) {
      lVar3 = uVar2 - (param_3 < in_stack_000008c7);
      if (lVar3 < 0) break;
      param_3 = param_3 - in_stack_000008c7;
      if (lVar3 == 0 && param_3 == 0) {
        __mulxf3(&local_res7cf,0,0);
        *(undefined2 *)(param_2 + 1) = local_res7d7;
        *param_2 = local_res7cf;
        return param_2;
      }
      uVar2 = lVar3 * 2 | param_3 >> 0x3f;
      uVar4 = uVar4 - 1;
      param_3 = param_3 * 2;
      if ((int)uVar4 <= (int)uVar8) goto LAB_0025b61c;
    }
    uVar2 = uVar2 << 1 | param_3 >> 0x3f;
    uVar4 = uVar4 - 1;
    param_3 = param_3 << 1;
  } while ((int)uVar8 < (int)uVar4);
LAB_0025b61c:
  iVar5 = (int)uVar8;
  bVar10 = param_3 < in_stack_000008c7;
  if ((-1 < (longlong)(uVar2 - bVar10)) &&
     (param_3 = param_3 - in_stack_000008c7, uVar2 == bVar10 && param_3 == 0)) {
    __mulxf3(&local_res7df,0,0);
    *(undefined2 *)(param_2 + 1) = local_res7e7;
    *param_2 = local_res7df;
    return param_2;
  }
  if (-1 < (longlong)param_3) {
    do {
      param_3 = param_3 * 2;
      uVar8 = uVar8 - 1;
      iVar5 = (int)uVar8;
    } while (param_3 < 0x8000000000000000);
  }
  if (iVar5 < -0x3f) {
    param_3 = 0;
  }
  else {
    if (0 < iVar5) {
      *(ushort *)(param_2 + 1) = uVar7 & 0x8000 | (ushort)iVar5;
      *param_2 = param_3;
      return param_2;
    }
    param_3 = param_3 >> (1U - (char)iVar5 & 0x3f);
  }
  *(ushort *)(param_2 + 1) = uVar7 & 0x8000;
  *param_2 = param_3;
  return param_2;
}

