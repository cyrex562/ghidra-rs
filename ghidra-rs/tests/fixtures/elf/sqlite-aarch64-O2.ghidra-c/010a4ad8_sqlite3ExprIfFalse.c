
void sqlite3ExprIfFalse(long param_1,byte *param_2,ulong param_3,uint param_4)

{
  int iVar1;
  byte bVar2;
  char cVar3;
  bool bVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  byte *pbVar7;
  undefined8 uVar8;
  uint uVar9;
  char *pcVar10;
  undefined8 *puVar11;
  undefined1 *puVar12;
  char *pcVar13;
  long lVar14;
  uint uVar15;
  int local_48;
  int local_44;
  
  lVar14 = *(long *)(param_1 + 0x10);
  local_44 = 0;
  local_48 = 0;
  if (param_2 == (byte *)0x0) {
    return;
  }
  if (lVar14 == 0) {
    return;
  }
  bVar2 = *param_2;
  uVar15 = (uint)bVar2;
  uVar9 = uVar15 ^ 1;
  uVar5 = (undefined4)param_3;
  if (0x33 < bVar2) {
    if (5 < uVar15 - 0x34) {
      if (uVar15 != 0xaa) {
        if (uVar15 == 0xae) {
          lVar14 = *(long *)(param_2 + 0x18);
          bVar2 = *(byte *)(lVar14 + 5);
          while ((bVar2 >> 4 & 1) != 0) {
            lVar14 = *(long *)(lVar14 + 0x10);
            bVar2 = *(byte *)(lVar14 + 5);
          }
          uVar8 = *(undefined8 *)(param_2 + 0x10);
          uVar5 = 0;
          if (param_2[2] != 0xaa) {
            uVar5 = 0x10;
          }
          if ((param_2[2] == 0xaa) == (*(char *)(*(long *)(lVar14 + 8) + 4) != '\0')) {
            sqlite3ExprIfFalse(param_1,uVar8,param_3,uVar5);
            goto LAB_010a4e24;
          }
          goto LAB_010a4dd4;
        }
        goto LAB_010a4c8c;
      }
LAB_010a4be0:
      param_4 = 0x80;
      uVar9 = 0x34;
      if (bVar2 != 0x2d) {
        uVar9 = 0x35;
      }
    }
    pcVar10 = *(char **)(param_2 + 0x10);
    cVar3 = *pcVar10;
    if (cVar3 == -0x51) {
      cVar3 = pcVar10[2];
    }
    pcVar13 = pcVar10;
    if (cVar3 == -0x50) {
LAB_010a4c1c:
      if (1 < **(int **)(pcVar13 + 0x20)) goto LAB_010a4c8c;
    }
    else if (cVar3 == -0x77) {
      pcVar13 = *(char **)(pcVar10 + 0x20);
      goto LAB_010a4c1c;
    }
    uVar5 = sqlite3ExprCodeTemp(param_1,pcVar10,&local_44);
    uVar6 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(param_2 + 0x18),&local_48);
    codeCompare(param_1,*(undefined8 *)(param_2 + 0x10),*(undefined8 *)(param_2 + 0x18),uVar9,uVar5,
                uVar6,param_3 & 0xffffffff,param_4,*(uint *)(param_2 + 4) >> 9 & 1);
    goto LAB_010a4e24;
  }
  uVar15 = (uint)bVar2;
  if (uVar15 < 0x30) {
    if (uVar15 - 0x2b < 2) {
      param_3 = param_3 & 0xffffffff;
      pbVar7 = (byte *)sqlite3ExprSimplifiedAndOr(param_2);
      if (pbVar7 == param_2) {
        if (uVar15 == 0x2c) {
          sqlite3ExprIfFalse(param_1,*(undefined8 *)(param_2 + 0x10),param_3,param_4);
          sqlite3ExprIfFalse(param_1,*(undefined8 *)(param_2 + 0x18),param_3,param_4);
        }
        else {
          uVar8 = *(undefined8 *)(param_2 + 0x10);
          iVar1 = *(int *)(param_1 + 0x44) + -1;
          *(int *)(param_1 + 0x44) = iVar1;
          sqlite3ExprIfTrue(param_1,uVar8,iVar1,param_4 ^ 0x10);
          sqlite3ExprIfFalse(param_1,*(undefined8 *)(param_2 + 0x18),param_3,param_4);
          sqlite3VdbeResolveLabel(lVar14,iVar1);
        }
      }
      else {
        sqlite3ExprIfFalse(param_1,pbVar7,param_3,param_4);
      }
      goto LAB_010a4e24;
    }
    if (uVar15 == 0x13) {
      uVar8 = *(undefined8 *)(param_2 + 0x10);
LAB_010a4dd4:
      sqlite3ExprIfTrue(param_1,uVar8);
      goto LAB_010a4e24;
    }
    if (bVar2 == 0x2d) goto LAB_010a4be0;
LAB_010a4c8c:
    if ((*(uint *)(param_2 + 4) & 0x20000001) == 0x20000000) {
      iVar1 = *(int *)(lVar14 + 0x98);
      if (iVar1 < *(int *)(lVar14 + 0x9c)) {
        puVar11 = (undefined8 *)(*(long *)(lVar14 + 0x90) + (long)iVar1 * 0x18);
        *(int *)(lVar14 + 0x98) = iVar1 + 1;
        *puVar11 = 0xb;
        *(undefined4 *)(puVar11 + 1) = uVar5;
        *(undefined4 *)((long)puVar11 + 0xc) = 0;
LAB_010a4dc8:
        puVar11[2] = 0;
        goto LAB_010a4e24;
      }
      uVar9 = 0xb;
      uVar6 = 0;
      goto LAB_010a4e1c;
    }
    if ((*(uint *)(param_2 + 4) & 0x10000001) == 0x10000000) goto LAB_010a4e24;
    uVar6 = sqlite3ExprCodeTemp(param_1,param_2,&local_44);
    iVar1 = *(int *)(lVar14 + 0x98);
    bVar4 = param_4 != 0;
    if (iVar1 < *(int *)(lVar14 + 0x9c)) {
      puVar11 = (undefined8 *)(*(long *)(lVar14 + 0x90) + (long)iVar1 * 0x18);
      *(int *)(lVar14 + 0x98) = iVar1 + 1;
      *(undefined4 *)puVar11 = 0x14;
      *(undefined4 *)((long)puVar11 + 4) = uVar6;
      *(undefined4 *)(puVar11 + 1) = uVar5;
      *(uint *)((long)puVar11 + 0xc) = (uint)bVar4;
      goto LAB_010a4dc8;
    }
    uVar9 = 0x14;
  }
  else {
    if (1 < uVar15 - 0x32) {
      if (uVar15 == 0x30) {
        exprCodeBetween(param_1,param_2,param_3,sqlite3ExprIfFalse,param_4);
        goto LAB_010a4e24;
      }
      if (uVar15 == 0x31) {
        if (param_4 == 0) {
          iVar1 = *(int *)(param_1 + 0x44) + -1;
          *(int *)(param_1 + 0x44) = iVar1;
          sqlite3ExprCodeIN(param_1,param_2,param_3,iVar1);
          sqlite3VdbeResolveLabel(lVar14,iVar1);
        }
        else {
          sqlite3ExprCodeIN(param_1,param_2,param_3,param_3 & 0xffffffff);
        }
        goto LAB_010a4e24;
      }
      goto LAB_010a4c8c;
    }
    uVar6 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(param_2 + 0x10),&local_44);
    iVar1 = *(int *)(lVar14 + 0x98);
    if (iVar1 < *(int *)(lVar14 + 0x9c)) {
      puVar12 = (undefined1 *)(*(long *)(lVar14 + 0x90) + (long)iVar1 * 0x18);
      *(int *)(lVar14 + 0x98) = iVar1 + 1;
      *puVar12 = (char)uVar9;
      *(undefined2 *)(puVar12 + 2) = 0;
      *(undefined4 *)(puVar12 + 4) = uVar6;
      *(undefined4 *)(puVar12 + 8) = uVar5;
      *(undefined4 *)(puVar12 + 0xc) = 0;
      *(undefined8 *)(puVar12 + 0x10) = 0;
      puVar12[1] = 0;
      goto LAB_010a4e24;
    }
LAB_010a4e1c:
    bVar4 = false;
  }
  growOp3(lVar14,uVar9,uVar6,param_3 & 0xffffffff,bVar4);
LAB_010a4e24:
  if (local_44 != 0) {
    bVar2 = *(byte *)(param_1 + 0x1f);
    if (bVar2 < 8) {
      *(byte *)(param_1 + 0x1f) = bVar2 + 1;
      *(int *)(param_1 + (ulong)bVar2 * 4 + 200) = local_44;
    }
  }
  if (local_48 != 0) {
    bVar2 = *(byte *)(param_1 + 0x1f);
    if (bVar2 < 8) {
      *(byte *)(param_1 + 0x1f) = bVar2 + 1;
      *(int *)(param_1 + (ulong)bVar2 * 4 + 200) = local_48;
    }
  }
  return;
}

