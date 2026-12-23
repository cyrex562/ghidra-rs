
void sqlite3ExprIfTrue(long param_1,byte *param_2,ulong param_3,uint param_4)

{
  int iVar1;
  int iVar2;
  char cVar3;
  bool bVar4;
  undefined4 uVar5;
  undefined4 uVar6;
  long lVar7;
  byte *pbVar8;
  undefined8 uVar9;
  int iVar10;
  char *pcVar11;
  undefined8 *puVar12;
  char *pcVar13;
  long lVar14;
  byte bVar15;
  uint uVar16;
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
  bVar15 = *param_2;
  uVar16 = (uint)bVar15;
  iVar10 = (int)param_3;
  if (0x33 < bVar15) {
    if (5 < uVar16 - 0x34) {
      if (uVar16 != 0xaa) {
        if (bVar15 == 0xae) {
          lVar14 = *(long *)(param_2 + 0x18);
          bVar15 = *(byte *)(lVar14 + 5);
          while ((bVar15 >> 4 & 1) != 0) {
            lVar14 = *(long *)(lVar14 + 0x10);
            bVar15 = *(byte *)(lVar14 + 5);
          }
          pbVar8 = *(byte **)(param_2 + 0x10);
          param_4 = 0x10;
          if (param_2[2] != 0xaa) {
            param_4 = 0;
          }
          if ((param_2[2] == 0xaa) != (*(char *)(*(long *)(lVar14 + 8) + 4) != '\0'))
          goto LAB_010aa58c;
          goto LAB_010aa6b8;
        }
        goto LAB_010aa454;
      }
LAB_010aa3a8:
      bVar4 = bVar15 == 0x2d;
      param_4 = 0x80;
      bVar15 = 0x34;
      if (bVar4) {
        bVar15 = 0x35;
      }
    }
    pcVar11 = *(char **)(param_2 + 0x10);
    cVar3 = *pcVar11;
    if (cVar3 == -0x51) {
      cVar3 = pcVar11[2];
    }
    pcVar13 = pcVar11;
    if (cVar3 == -0x50) {
LAB_010aa3e4:
      if (1 < **(int **)(pcVar13 + 0x20)) goto LAB_010aa454;
    }
    else if (cVar3 == -0x77) {
      pcVar13 = *(char **)(pcVar11 + 0x20);
      goto LAB_010aa3e4;
    }
    uVar6 = sqlite3ExprCodeTemp(param_1,pcVar11,&local_44);
    uVar5 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(param_2 + 0x18),&local_48);
    codeCompare(param_1,*(undefined8 *)(param_2 + 0x10),*(undefined8 *)(param_2 + 0x18),bVar15,uVar6
                ,uVar5,param_3 & 0xffffffff,param_4,*(uint *)(param_2 + 4) >> 9 & 1);
    goto LAB_010aa6bc;
  }
  if (uVar16 == 0x2f || bVar15 < 0x2f) {
    if (uVar16 - 0x2b < 2) {
      param_3 = param_3 & 0xffffffff;
      pbVar8 = (byte *)sqlite3ExprSimplifiedAndOr(param_2);
      if (pbVar8 == param_2) {
        if (uVar16 == 0x2c) {
          uVar9 = *(undefined8 *)(param_2 + 0x10);
          iVar10 = *(int *)(param_1 + 0x44) + -1;
          *(int *)(param_1 + 0x44) = iVar10;
          sqlite3ExprIfFalse(param_1,uVar9,iVar10,param_4 ^ 0x10);
          sqlite3ExprIfTrue(param_1,*(undefined8 *)(param_2 + 0x18),param_3,param_4);
          sqlite3VdbeResolveLabel(lVar14,iVar10);
          goto LAB_010aa6bc;
        }
        sqlite3ExprIfTrue(param_1,*(undefined8 *)(param_2 + 0x10),param_3,param_4);
        pbVar8 = *(byte **)(param_2 + 0x18);
      }
LAB_010aa6b8:
      sqlite3ExprIfTrue(param_1,pbVar8,param_3,param_4);
      goto LAB_010aa6bc;
    }
    if (bVar15 == 0x13) {
      pbVar8 = *(byte **)(param_2 + 0x10);
LAB_010aa58c:
      sqlite3ExprIfFalse(param_1,pbVar8);
      goto LAB_010aa6bc;
    }
    if (bVar15 == 0x2d) goto LAB_010aa3a8;
LAB_010aa454:
    if ((*(uint *)(param_2 + 4) & 0x10000001) == 0x10000000) {
      iVar1 = *(int *)(lVar14 + 0x98);
      if (*(int *)(lVar14 + 0x9c) <= iVar1) {
        bVar15 = 0xb;
        uVar6 = 0;
        goto LAB_010aa5d4;
      }
      puVar12 = (undefined8 *)(*(long *)(lVar14 + 0x90) + (long)iVar1 * 0x18);
      *(int *)(lVar14 + 0x98) = iVar1 + 1;
      *puVar12 = 0xb;
      *(int *)(puVar12 + 1) = iVar10;
      *(undefined4 *)((long)puVar12 + 0xc) = 0;
    }
    else {
      if ((*(uint *)(param_2 + 4) & 0x20000001) == 0x20000000) goto LAB_010aa6bc;
      uVar6 = sqlite3ExprCodeTemp(param_1,param_2,&local_44);
      iVar1 = *(int *)(lVar14 + 0x98);
      if (*(int *)(lVar14 + 0x9c) <= iVar1) {
        growOp3(lVar14,0x12,uVar6,param_3 & 0xffffffff);
        goto LAB_010aa6bc;
      }
      puVar12 = (undefined8 *)(*(long *)(lVar14 + 0x90) + (long)iVar1 * 0x18);
      *(int *)(lVar14 + 0x98) = iVar1 + 1;
      *(undefined4 *)puVar12 = 0x12;
      *(undefined4 *)((long)puVar12 + 4) = uVar6;
      *(int *)(puVar12 + 1) = iVar10;
      *(uint *)((long)puVar12 + 0xc) = (uint)(param_4 != 0);
    }
    puVar12[2] = 0;
  }
  else {
    if (1 < uVar16 - 0x32) {
      if (uVar16 == 0x30) {
        exprCodeBetween(param_1,param_2,param_3,sqlite3ExprIfTrue,param_4);
        goto LAB_010aa6bc;
      }
      if (uVar16 == 0x31) {
        iVar2 = *(int *)(param_1 + 0x44);
        iVar1 = iVar2 + -1;
        if (param_4 != 0) {
          iVar1 = iVar10;
        }
        *(int *)(param_1 + 0x44) = iVar2 + -1;
        sqlite3ExprCodeIN(param_1,param_2,iVar2 + -1,iVar1);
        iVar1 = *(int *)(lVar14 + 0x98);
        if (iVar1 < *(int *)(lVar14 + 0x9c)) {
          puVar12 = (undefined8 *)(*(long *)(lVar14 + 0x90) + (long)iVar1 * 0x18);
          *(int *)(lVar14 + 0x98) = iVar1 + 1;
          *puVar12 = 0xb;
          *(int *)(puVar12 + 1) = iVar10;
          *(undefined4 *)((long)puVar12 + 0xc) = 0;
          puVar12[2] = 0;
        }
        else {
          growOp3(lVar14,0xb,0,param_3 & 0xffffffff,0);
        }
        lVar7 = *(long *)(lVar14 + 0x18);
        if (*(int *)(lVar7 + 0x44) + *(int *)(lVar7 + 0x48) < 0) {
          resizeResolveLabel(lVar7,lVar14);
        }
        else {
          *(undefined4 *)(*(long *)(lVar7 + 0x50) + (long)-iVar2 * 4) =
               *(undefined4 *)(lVar14 + 0x98);
        }
        goto LAB_010aa6bc;
      }
      goto LAB_010aa454;
    }
    uVar6 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(param_2 + 0x10),&local_44);
    iVar1 = *(int *)(lVar14 + 0x98);
    if (iVar1 < *(int *)(lVar14 + 0x9c)) {
      pbVar8 = (byte *)(*(long *)(lVar14 + 0x90) + (long)iVar1 * 0x18);
      *(int *)(lVar14 + 0x98) = iVar1 + 1;
      *pbVar8 = bVar15;
      pbVar8[2] = 0;
      pbVar8[3] = 0;
      *(undefined4 *)(pbVar8 + 4) = uVar6;
      *(int *)(pbVar8 + 8) = iVar10;
      pbVar8[0xc] = 0;
      pbVar8[0xd] = 0;
      pbVar8[0xe] = 0;
      pbVar8[0xf] = 0;
      pbVar8[0x10] = 0;
      pbVar8[0x11] = 0;
      pbVar8[0x12] = 0;
      pbVar8[0x13] = 0;
      pbVar8[0x14] = 0;
      pbVar8[0x15] = 0;
      pbVar8[0x16] = 0;
      pbVar8[0x17] = 0;
      pbVar8[1] = 0;
      goto LAB_010aa6bc;
    }
LAB_010aa5d4:
    growOp3(lVar14,bVar15,uVar6,param_3 & 0xffffffff,0);
  }
LAB_010aa6bc:
  if (local_44 != 0) {
    bVar15 = *(byte *)(param_1 + 0x1f);
    if (bVar15 < 8) {
      *(byte *)(param_1 + 0x1f) = bVar15 + 1;
      *(int *)(param_1 + (ulong)bVar15 * 4 + 200) = local_44;
    }
  }
  if (local_48 != 0) {
    bVar15 = *(byte *)(param_1 + 0x1f);
    if (bVar15 < 8) {
      *(byte *)(param_1 + 0x1f) = bVar15 + 1;
      *(int *)(param_1 + (ulong)bVar15 * 4 + 200) = local_48;
    }
  }
  return;
}

