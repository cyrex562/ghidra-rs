
undefined8 * FUN_140055340(longlong param_1,longlong param_2)

{
  uint uVar1;
  int iVar2;
  longlong lVar3;
  undefined8 *puVar4;
  int iVar5;
  int *piVar6;
  uint *puVar7;
  uint *puVar8;
  ulonglong uVar9;
  longlong lVar10;
  uint uVar11;
  
  uVar11 = *(int *)(param_1 + 0x14) - *(int *)(param_2 + 0x14);
  if (uVar11 == 0) {
    lVar3 = (longlong)*(int *)(param_2 + 0x14) * 4 + 0x1c;
    do {
      uVar11 = *(uint *)(param_2 + -8 + lVar3);
      uVar1 = *(uint *)(param_1 + -8 + lVar3);
      if (uVar1 != uVar11) {
        uVar11 = (uint)(uVar11 <= uVar1) * 2 - 1;
        goto LAB_1400553e9;
      }
      lVar3 = lVar3 + -4;
    } while (0x1c < lVar3);
    FUN_140054a30(0);
    if (DAT_140073570 == (undefined8 *)0x0) {
      if (((longlong)(PTR_DAT_140072118 + -0x1400735f0) >> 3) + 4U < 0x121) {
        puVar4 = (undefined8 *)PTR_DAT_140072118;
        PTR_DAT_140072118 = PTR_DAT_140072118 + 0x20;
      }
      else {
        puVar4 = malloc(0x20);
        if (puVar4 == (undefined8 *)0x0) goto LAB_140055518;
      }
      puVar4[1] = 0x100000000;
    }
    else {
      puVar4 = DAT_140073570;
      DAT_140073570 = (undefined8 *)*DAT_140073570;
    }
    if (DAT_140073500 == 2) {
      LeaveCriticalSection((LPCRITICAL_SECTION)&DAT_140073510);
    }
    puVar4[2] = 0x100000000;
    *(undefined4 *)(puVar4 + 3) = 0;
  }
  else {
LAB_1400553e9:
    lVar3 = param_1;
    if ((int)uVar11 < 0) {
      lVar3 = param_2;
    }
    puVar4 = FUN_140054940(*(int *)(lVar3 + 8));
    if (puVar4 != (undefined8 *)0x0) {
      if ((int)uVar11 < 0) {
        param_2 = param_1;
      }
      *(uint *)(puVar4 + 2) = uVar11 >> 0x1f;
      iVar5 = *(int *)(lVar3 + 0x14);
      iVar2 = *(int *)(param_2 + 0x14);
      puVar7 = (uint *)(param_2 + 0x18);
      piVar6 = (int *)(puVar4 + 3);
      uVar9 = 0;
      puVar8 = (uint *)(lVar3 + 0x18);
      do {
        uVar11 = *puVar7;
        uVar1 = *puVar8;
        puVar8 = puVar8 + 1;
        puVar7 = puVar7 + 1;
        lVar10 = (ulonglong)uVar1 - (uVar11 + uVar9);
        *piVar6 = (int)lVar10;
        uVar9 = (ulonglong)((uint)((ulonglong)lVar10 >> 0x20) & 1);
        piVar6 = piVar6 + 1;
      } while (puVar7 < (uint *)(param_2 + (longlong)iVar2 * 4 + 0x18));
      for (; puVar8 < (uint *)(lVar3 + 0x18) + iVar5; puVar8 = puVar8 + 1) {
        lVar10 = *puVar8 - uVar9;
        uVar9 = (ulonglong)((uint)((ulonglong)lVar10 >> 0x20) & 1);
        *piVar6 = (int)lVar10;
        piVar6 = piVar6 + 1;
      }
      iVar5 = iVar5 + 1;
      do {
        piVar6 = piVar6 + -1;
        iVar5 = iVar5 + -1;
      } while (*piVar6 == 0);
      *(int *)((longlong)puVar4 + 0x14) = iVar5;
      return puVar4;
    }
LAB_140055518:
    puVar4 = (undefined8 *)0x0;
  }
  return puVar4;
}

