
undefined8 * FUN_140052100(undefined8 *param_1,int param_2,int param_3)

{
  uint uVar1;
  uint uVar2;
  undefined8 *puVar3;
  uint *puVar4;
  longlong lVar5;
  uint uVar6;
  longlong lVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  
  uVar1 = *(uint *)((longlong)param_1 + 0x14);
  uVar2 = 1;
  if (1 < (int)uVar1) {
    uVar2 = uVar1;
  }
  puVar4 = (uint *)(param_1 + 3);
  uVar9 = (ulonglong)param_3;
  lVar5 = (longlong)param_2;
  if (3 < (longlong)(int)uVar1) {
    uVar6 = uVar2 & 0x7ffffffc;
    do {
      uVar9 = (ulonglong)*puVar4 * lVar5 + uVar9;
      *puVar4 = (uint)uVar9;
      uVar9 = (ulonglong)puVar4[1] * lVar5 + (uVar9 >> 0x20);
      puVar4[1] = (uint)uVar9;
      uVar9 = (ulonglong)puVar4[2] * lVar5 + (uVar9 >> 0x20);
      puVar4[2] = (uint)uVar9;
      uVar9 = (ulonglong)puVar4[3] * lVar5 + (uVar9 >> 0x20);
      puVar4[3] = (uint)uVar9;
      uVar9 = uVar9 >> 0x20;
      puVar4 = puVar4 + 4;
      uVar6 = uVar6 - 4;
    } while (uVar6 != 0);
    if ((uVar2 & 3) == 0) goto LAB_1400521bf;
  }
  lVar7 = 0;
  do {
    uVar8 = (ulonglong)puVar4[lVar7] * lVar5 + uVar9;
    uVar9 = uVar8 >> 0x20;
    puVar4[lVar7] = (uint)uVar8;
    lVar7 = lVar7 + 1;
  } while ((uVar2 & 3) != (uint)lVar7);
LAB_1400521bf:
  if (uVar9 != 0) {
    if ((int)uVar1 < *(int *)((longlong)param_1 + 0xc)) {
    }
    else {
      puVar3 = FUN_140051ef0(*(int *)(param_1 + 1) + 1);
      if (puVar3 == (undefined8 *)0x0) {
        return (undefined8 *)0x0;
      }
      FUN_140010230(puVar3 + 2,param_1 + 2,(longlong)*(int *)((longlong)param_1 + 0x14) * 4 + 8);
      if (*(int *)(param_1 + 1) < 10) {
        FUN_140051fe0(0);
        *param_1 = (&DAT_140070570)[*(int *)(param_1 + 1)];
        (&DAT_140070570)[*(int *)(param_1 + 1)] = param_1;
        param_1 = puVar3;
        if (DAT_140070500 == 2) {
          LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_140070510);
        }
      }
      else {
        free(param_1);
        param_1 = puVar3;
      }
    }
    *(int *)((longlong)param_1 + (longlong)(int)uVar1 * 4 + 0x18) = (int)uVar9;
    *(uint *)((longlong)param_1 + 0x14) = uVar1 + 1;
  }
  return param_1;
}

