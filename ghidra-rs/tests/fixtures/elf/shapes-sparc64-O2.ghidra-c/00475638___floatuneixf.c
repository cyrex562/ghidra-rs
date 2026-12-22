
/* WARNING: Removing unreachable block (ram,0x00475760) */
/* WARNING: Removing unreachable block (ram,0x004757c4) */
/* WARNING: Removing unreachable block (ram,0x0047582c) */
/* WARNING: Removing unreachable block (ram,0x00475a34) */
/* WARNING: Removing unreachable block (ram,0x00475638) */
/* WARNING: Removing unreachable block (ram,0x00475a14) */
/* WARNING: Removing unreachable block (ram,0x00475728) */
/* WARNING: Removing unreachable block (ram,0x00475790) */
/* WARNING: Removing unreachable block (ram,0x00475668) */

undefined8 *
__floatuneixf(undefined8 local_res7ef,undefined8 *param_2,int *param_3,ulonglong param_4)

{
  int iVar1;
  char cVar2;
  longlong lVar3;
  int *piVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  undefined8 local_res78f;
  undefined8 local_res797;
  undefined8 local_res79f;
  undefined2 local_res7a7;
  undefined8 local_res7af;
  undefined2 local_res7b7;
  undefined8 local_res7bf;
  undefined2 local_res7c7;
  undefined8 local_res7cf;
  undefined2 local_res7d7;
  undefined8 local_res7df;
  undefined8 local_res7e7;
  undefined2 local_res7f7;
  
  if (param_4 == 0) {
    uVar5 = 1;
  }
  else {
    cVar2 = '\x10';
    if ((int)((param_4 + 7 & 0x1fff8) >> 3) != 1) {
      cVar2 = '\0';
      __clzdi2();
    }
    uVar6 = 1L << (0x10U - cVar2 & 0x1f) & 0xffffffff0001ffff;
    uVar5 = 0x10;
    if ((uint)uVar6 < 0x10) {
      uVar5 = uVar6;
    }
  }
  uVar7 = (((param_4 & 0xfff8) >> 3) + (ulonglong)((param_4 & 7) != 0) + uVar5) - 1 & -uVar5;
  uVar6 = uVar7 & 0xffff;
  uVar5 = uVar6 >> 2;
  if (uVar5 < 2) {
    if (uVar5 == 0) {
      *(undefined2 *)(param_2 + 1) = 0;
      *param_2 = 0;
      return param_2;
    }
    if (uVar5 == 1) {
      __floatunsixf(&local_res79f,*param_3);
      *(undefined2 *)(param_2 + 1) = local_res7a7;
      *param_2 = local_res79f;
      return param_2;
    }
  }
  else {
    if (uVar5 == 2) {
      __floatundixf(&local_res7af,*(undefined8 *)param_3);
      *(undefined2 *)(param_2 + 1) = local_res7b7;
      *param_2 = local_res7af;
      return param_2;
    }
    if (uVar5 == 3) {
      __floatuntixf(&local_res7bf);
      *(undefined2 *)(param_2 + 1) = local_res7c7;
      *param_2 = local_res7bf;
      return param_2;
    }
    if (uVar5 == 4) {
      __floatuntixf(&local_res7cf);
      *(undefined2 *)(param_2 + 1) = local_res7d7;
      *param_2 = local_res7cf;
      return param_2;
    }
  }
  if ((uVar7 & 0xffff) == 0) {
    lVar3 = 0;
  }
  else {
    lVar3 = 0;
    piVar4 = param_3;
    do {
      uVar5 = uVar5 - 1;
      iVar1 = *piVar4;
      uVar7 = 0x20;
      if (iVar1 != 0) {
        uVar7 = 0;
        __clzdi2();
      }
      lVar3 = lVar3 + (uVar7 & 0xffffffff);
    } while ((iVar1 == 0) && (piVar4 = piVar4 + 1, uVar5 != 0));
  }
  uVar5 = uVar6 * 8 - lVar3;
  uVar7 = uVar5 - 0x42;
  if (uVar5 < uVar7) {
    uVar7 = 0;
  }
  if (uVar7 >> 5 != 0) {
    lVar3 = (uVar7 >> 5) << 2;
    param_3 = (int *)(uVar6 + (longlong)param_3);
    do {
      param_3 = param_3 + -1;
      if (*param_3 != 0) break;
      lVar3 = lVar3 + -4;
    } while (lVar3 != 0);
  }
  __floatuntixf(&local_res78f);
  local_res7df = local_res78f;
  local_res7e7 = local_res797;
  FUN_0044a618(&local_res7ef,&local_res7df,uVar7);
  *(undefined2 *)(param_2 + 1) = local_res7f7;
  *param_2 = local_res7ef;
  return param_2;
}

