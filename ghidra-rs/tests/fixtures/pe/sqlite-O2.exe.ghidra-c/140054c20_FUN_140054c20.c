
void FUN_140054c20(longlong param_1)

{
  undefined8 *puVar1;
  ulonglong *puVar2;
  ulonglong *puVar3;
  longlong lVar4;
  undefined8 *puVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  undefined4 uVar12;
  undefined4 uVar13;
  undefined4 uVar14;
  undefined4 uVar15;
  undefined4 uVar16;
  undefined4 uVar17;
  undefined4 uVar18;
  undefined4 uVar19;
  undefined4 uVar20;
  ulonglong uVar21;
  ulonglong uVar22;
  ulonglong uVar23;
  int iVar24;
  longlong lVar25;
  longlong lVar26;
  int iVar27;
  longlong lVar28;
  
  if (*(int *)(param_1 + 0x28) < 3) {
    *(undefined4 *)(param_1 + 0x28) = 2;
  }
  else {
    iVar27 = 2;
    lVar26 = 2;
    lVar28 = 0x40;
    do {
      lVar4 = *(longlong *)(param_1 + 0x20);
      puVar2 = (ulonglong *)(lVar4 + lVar28);
      if (*(longlong *)(lVar4 + 8 + lVar28) == 0) {
        puVar1 = (undefined8 *)*puVar2;
        if (puVar1 == (undefined8 *)0x0) {
LAB_140054d20:
          *puVar2 = 0;
        }
        else if (*(longlong *)(param_1 + 0x300) == 0) {
          if (*(undefined8 **)(param_1 + 0x1f0) <= puVar1) {
LAB_140054cee:
            if (DAT_14011ca28 != 0) {
              iVar24 = (*DAT_14011ca60)(puVar1);
              DAT_14011e7a0 = DAT_14011e7a0 - iVar24;
              DAT_14011e7e8 = DAT_14011e7e8 + -1;
            }
            (*DAT_14011ca50)(puVar1);
            goto LAB_140054d20;
          }
          if (puVar1 < *(undefined8 **)(param_1 + 0x1e0)) {
            if (puVar1 < *(undefined8 **)(param_1 + 0x1e8)) goto LAB_140054cee;
            *puVar1 = *(undefined8 *)(param_1 + 0x1c8);
            *(undefined8 **)(param_1 + 0x1c8) = puVar1;
            *puVar2 = 0;
          }
          else {
            *puVar1 = *(undefined8 *)(param_1 + 0x1d8);
            *(undefined8 **)(param_1 + 0x1d8) = puVar1;
            *puVar2 = 0;
          }
        }
        else {
          FUN_14001cf80(param_1,(ulonglong)puVar1);
          *puVar2 = 0;
        }
      }
      else {
        if (iVar27 < lVar26) {
          lVar25 = (longlong)iVar27 * 0x20;
          uVar21 = *puVar2;
          uVar22 = puVar2[1];
          uVar23 = puVar2[3];
          puVar3 = (ulonglong *)(lVar4 + 0x10 + lVar25);
          *puVar3 = puVar2[2];
          puVar3[1] = uVar23;
          puVar2 = (ulonglong *)(lVar4 + lVar25);
          *puVar2 = uVar21;
          puVar2[1] = uVar22;
        }
        iVar27 = iVar27 + 1;
      }
      lVar26 = lVar26 + 1;
      lVar28 = lVar28 + 0x20;
    } while (lVar26 < *(int *)(param_1 + 0x28));
    *(int *)(param_1 + 0x28) = iVar27;
    if (2 < iVar27) {
      return;
    }
  }
  puVar5 = *(undefined8 **)(param_1 + 0x20);
  puVar1 = (undefined8 *)(param_1 + 0x298);
  if (puVar5 == puVar1) {
    return;
  }
  uVar6 = *(undefined4 *)puVar5;
  uVar7 = *(undefined4 *)((longlong)puVar5 + 4);
  uVar8 = *(undefined4 *)(puVar5 + 1);
  uVar9 = *(undefined4 *)((longlong)puVar5 + 0xc);
  uVar10 = *(undefined4 *)(puVar5 + 2);
  uVar11 = *(undefined4 *)((longlong)puVar5 + 0x14);
  uVar12 = *(undefined4 *)(puVar5 + 3);
  uVar13 = *(undefined4 *)((longlong)puVar5 + 0x1c);
  uVar14 = *(undefined4 *)(puVar5 + 4);
  uVar15 = *(undefined4 *)((longlong)puVar5 + 0x24);
  uVar16 = *(undefined4 *)(puVar5 + 5);
  uVar17 = *(undefined4 *)((longlong)puVar5 + 0x2c);
  uVar18 = *(undefined4 *)((longlong)puVar5 + 0x34);
  uVar19 = *(undefined4 *)(puVar5 + 7);
  uVar20 = *(undefined4 *)((longlong)puVar5 + 0x3c);
  *(undefined4 *)(param_1 + 0x2c8) = *(undefined4 *)(puVar5 + 6);
  *(undefined4 *)(param_1 + 0x2cc) = uVar18;
  *(undefined4 *)(param_1 + 0x2d0) = uVar19;
  *(undefined4 *)(param_1 + 0x2d4) = uVar20;
  *(undefined4 *)(param_1 + 0x2b8) = uVar14;
  *(undefined4 *)(param_1 + 700) = uVar15;
  *(undefined4 *)(param_1 + 0x2c0) = uVar16;
  *(undefined4 *)(param_1 + 0x2c4) = uVar17;
  *(undefined4 *)(param_1 + 0x2a8) = uVar10;
  *(undefined4 *)(param_1 + 0x2ac) = uVar11;
  *(undefined4 *)(param_1 + 0x2b0) = uVar12;
  *(undefined4 *)(param_1 + 0x2b4) = uVar13;
  *(undefined4 *)puVar1 = uVar6;
  *(undefined4 *)(param_1 + 0x29c) = uVar7;
  *(undefined4 *)(param_1 + 0x2a0) = uVar8;
  *(undefined4 *)(param_1 + 0x2a4) = uVar9;
  if (*(longlong *)(param_1 + 0x300) != 0) {
    FUN_14001cf80(param_1,(ulonglong)puVar5);
    goto LAB_140054e34;
  }
  if (puVar5 < *(undefined8 **)(param_1 + 0x1f0)) {
    if (*(undefined8 **)(param_1 + 0x1e0) <= puVar5) {
      *puVar5 = *(undefined8 *)(param_1 + 0x1d8);
      *(undefined8 **)(param_1 + 0x1d8) = puVar5;
      goto LAB_140054e34;
    }
    if (*(undefined8 **)(param_1 + 0x1e8) <= puVar5) {
      *puVar5 = *(undefined8 *)(param_1 + 0x1c8);
      *(undefined8 **)(param_1 + 0x1c8) = puVar5;
      goto LAB_140054e34;
    }
  }
  if (DAT_14011ca28 != 0) {
    iVar27 = (*DAT_14011ca60)(puVar5);
    DAT_14011e7a0 = DAT_14011e7a0 - iVar27;
    DAT_14011e7e8 = DAT_14011e7e8 + -1;
  }
  (*DAT_14011ca50)(puVar5);
LAB_140054e34:
  *(undefined8 **)(param_1 + 0x20) = puVar1;
  return;
}

