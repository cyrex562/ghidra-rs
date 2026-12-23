
void computeLimitRegisters(long *param_1,long param_2,undefined4 param_3)

{
  int iVar1;
  int iVar2;
  int iVar3;
  bool bVar4;
  int iVar5;
  int iVar6;
  undefined1 uVar7;
  undefined8 uVar8;
  short sVar9;
  short sVar10;
  undefined4 *puVar11;
  undefined8 *puVar12;
  long lVar13;
  undefined1 *puVar14;
  short sVar15;
  ulong uVar16;
  ulong uVar17;
  long lVar18;
  ulong uVar19;
  long lVar20;
  uint local_34;
  
  if (*(int *)(param_2 + 8) != 0) {
    return;
  }
  lVar20 = *(long *)(param_2 + 0x60);
  if (lVar20 == 0) {
    return;
  }
  lVar18 = param_1[2];
  iVar1 = (int)param_1[7] + 1;
  *(int *)(param_1 + 7) = iVar1;
  *(int *)(param_2 + 8) = iVar1;
  if (lVar18 == 0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    lVar18 = sqlite3VdbeCreate(param_1);
  }
  iVar5 = sqlite3ExprIsInteger(*(undefined8 *)(lVar20 + 0x10),&local_34);
  if (iVar5 == 0) {
    if (param_1[2] != 0) {
      lVar13 = *(long *)(lVar20 + 0x10);
      iVar5 = sqlite3ExprCodeTarget(param_1,lVar13,iVar1);
      if (iVar5 != iVar1) {
        if ((lVar13 == 0) || ((*(byte *)(lVar13 + 6) >> 5 & 1) == 0)) {
          uVar7 = 0x4f;
        }
        else {
          uVar7 = 0x4e;
        }
        lVar13 = param_1[2];
        iVar2 = *(int *)(lVar13 + 0x98);
        if (iVar2 < *(int *)(lVar13 + 0x9c)) {
          puVar14 = (undefined1 *)(*(long *)(lVar13 + 0x90) + (long)iVar2 * 0x18);
          *(int *)(lVar13 + 0x98) = iVar2 + 1;
          *puVar14 = uVar7;
          *(undefined2 *)(puVar14 + 2) = 0;
          *(int *)(puVar14 + 4) = iVar5;
          *(int *)(puVar14 + 8) = iVar1;
          *(undefined4 *)(puVar14 + 0xc) = 0;
          *(undefined8 *)(puVar14 + 0x10) = 0;
          puVar14[1] = 0;
        }
        else {
          growOp3();
        }
      }
    }
    iVar5 = *(int *)(lVar18 + 0x98);
    if (iVar5 < *(int *)(lVar18 + 0x9c)) {
      puVar11 = (undefined4 *)(*(long *)(lVar18 + 0x90) + (long)iVar5 * 0x18);
      *(int *)(lVar18 + 0x98) = iVar5 + 1;
      *puVar11 = 0xf;
      puVar11[1] = iVar1;
      *(undefined8 *)(puVar11 + 2) = 0;
      *(undefined8 *)(puVar11 + 4) = 0;
    }
    else {
      growOp3(lVar18,0xf,iVar1,0,0);
    }
    iVar5 = *(int *)(lVar18 + 0x98);
    if (*(int *)(lVar18 + 0x9c) <= iVar5) {
      uVar8 = 0x14;
      iVar5 = iVar1;
LAB_010ba158:
      growOp3(lVar18,uVar8,iVar5,param_3,0);
      lVar20 = *(long *)(lVar20 + 0x18);
      goto joined_r0x010ba168;
    }
    puVar12 = (undefined8 *)(*(long *)(lVar18 + 0x90) + (long)iVar5 * 0x18);
    *(int *)(lVar18 + 0x98) = iVar5 + 1;
    *(undefined4 *)puVar12 = 0x14;
    *(int *)((long)puVar12 + 4) = iVar1;
LAB_010ba138:
    *(undefined4 *)(puVar12 + 1) = param_3;
    *(undefined4 *)((long)puVar12 + 0xc) = 0;
    puVar12[2] = 0;
  }
  else {
    iVar5 = *(int *)(lVar18 + 0x98);
    uVar19 = (ulong)local_34;
    if (iVar5 < *(int *)(lVar18 + 0x9c)) {
      puVar11 = (undefined4 *)(*(long *)(lVar18 + 0x90) + (long)iVar5 * 0x18);
      *(int *)(lVar18 + 0x98) = iVar5 + 1;
      *puVar11 = 0x46;
      puVar11[1] = local_34;
      puVar11[2] = iVar1;
      puVar11[3] = 0;
      *(undefined8 *)(puVar11 + 4) = 0;
    }
    else {
      growOp3(lVar18,0x46,uVar19,iVar1,0);
    }
    if (local_34 == 0) {
      iVar5 = *(int *)(lVar18 + 0x98);
      if (*(int *)(lVar18 + 0x9c) <= iVar5) {
        uVar8 = 0xb;
        iVar5 = 0;
        goto LAB_010ba158;
      }
      puVar12 = (undefined8 *)(*(long *)(lVar18 + 0x90) + (long)iVar5 * 0x18);
      *(int *)(lVar18 + 0x98) = iVar5 + 1;
      *puVar12 = 0xb;
      goto LAB_010ba138;
    }
    if (-1 < (int)local_34) {
      sVar9 = *(short *)(param_2 + 2);
      if (local_34 < 8) {
        if (local_34 == 1) {
          if (0 < sVar9) {
            sVar9 = 0;
            goto LAB_010ba050;
          }
        }
        else {
          uVar17 = uVar19;
          sVar10 = 0x28;
          do {
            sVar15 = sVar10;
            bVar4 = uVar17 < 4;
            uVar17 = uVar17 << 1;
            sVar10 = sVar15 + -10;
          } while (bVar4);
          if ((short)(sVar15 + *(short *)("0123456789:;<=>?`abcdefghijklmno" +
                                         (uVar17 & 6) * 2 + 0x20) + -0x14) < sVar9) {
            sVar9 = 0x28;
            do {
              bVar4 = uVar19 < 4;
              uVar19 = uVar19 << 1;
              sVar9 = sVar9 + -10;
            } while (bVar4);
            goto LAB_010ba038;
          }
        }
      }
      else {
        sVar10 = 0x28;
        uVar17 = uVar19;
        uVar16 = uVar19;
        if (0xff < local_34) {
          do {
            uVar16 = uVar17 >> 4;
            sVar10 = sVar10 + 0x28;
            bVar4 = 0xfff < uVar17;
            uVar17 = uVar16;
          } while (bVar4);
        }
        uVar17 = uVar16;
        if (0xf < uVar16) {
          do {
            uVar16 = uVar17 >> 1;
            sVar10 = sVar10 + 10;
            bVar4 = 0x1f < uVar17;
            uVar17 = uVar16;
          } while (bVar4);
        }
        if ((short)(sVar10 + *(short *)("0123456789:;<=>?`abcdefghijklmno" + (uVar16 & 7) * 2 + 0x20
                                       ) + -10) < sVar9) {
          sVar9 = 0x28;
          uVar17 = uVar19;
          if (0xff < local_34) {
            do {
              uVar19 = uVar17 >> 4;
              sVar9 = sVar9 + 0x28;
              bVar4 = 0xfff < uVar17;
              uVar17 = uVar19;
            } while (bVar4);
          }
          uVar17 = uVar19;
          if (0xf < uVar19) {
            do {
              uVar19 = uVar17 >> 1;
              sVar9 = sVar9 + 10;
              bVar4 = 0x1f < uVar17;
              uVar17 = uVar19;
            } while (bVar4);
          }
LAB_010ba038:
          sVar9 = sVar9 + *(short *)("0123456789:;<=>?`abcdefghijklmno" + (uVar19 & 7) * 2 + 0x20) +
                  -10;
LAB_010ba050:
          *(short *)(param_2 + 2) = sVar9;
          *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) | 0x4000;
          lVar20 = *(long *)(lVar20 + 0x18);
          goto joined_r0x010ba168;
        }
      }
    }
  }
  lVar20 = *(long *)(lVar20 + 0x18);
joined_r0x010ba168:
  if (lVar20 != 0) {
    lVar13 = param_1[2];
    iVar5 = (int)param_1[7] + 1;
    iVar2 = (int)param_1[7] + 2;
    *(int *)(param_2 + 0xc) = iVar5;
    *(int *)(param_1 + 7) = iVar2;
    if ((lVar13 != 0) && (iVar6 = sqlite3ExprCodeTarget(param_1,lVar20,iVar5), iVar6 != iVar5)) {
      lVar13 = param_1[2];
      iVar3 = *(int *)(lVar13 + 0x98);
      uVar7 = 0x4e;
      if ((*(byte *)(lVar20 + 6) & 0x20) == 0) {
        uVar7 = 0x4f;
      }
      if (iVar3 < *(int *)(lVar13 + 0x9c)) {
        puVar14 = (undefined1 *)(*(long *)(lVar13 + 0x90) + (long)iVar3 * 0x18);
        *(int *)(lVar13 + 0x98) = iVar3 + 1;
        *puVar14 = uVar7;
        *(undefined2 *)(puVar14 + 2) = 0;
        *(int *)(puVar14 + 4) = iVar6;
        *(int *)(puVar14 + 8) = iVar5;
        *(undefined4 *)(puVar14 + 0xc) = 0;
        *(undefined8 *)(puVar14 + 0x10) = 0;
        puVar14[1] = 0;
      }
      else {
        growOp3();
      }
    }
    iVar6 = *(int *)(lVar18 + 0x98);
    if (iVar6 < *(int *)(lVar18 + 0x9c)) {
      puVar11 = (undefined4 *)(*(long *)(lVar18 + 0x90) + (long)iVar6 * 0x18);
      *(int *)(lVar18 + 0x98) = iVar6 + 1;
      *puVar11 = 0xf;
      puVar11[1] = iVar5;
      *(undefined8 *)(puVar11 + 2) = 0;
      *(undefined8 *)(puVar11 + 4) = 0;
    }
    else {
      growOp3(lVar18,0xf,iVar5,0,0);
    }
    iVar6 = *(int *)(lVar18 + 0x98);
    if (*(int *)(lVar18 + 0x9c) <= iVar6) {
      growOp3(lVar18,0x9e,iVar1,iVar2,iVar5);
      return;
    }
    puVar11 = (undefined4 *)(*(long *)(lVar18 + 0x90) + (long)iVar6 * 0x18);
    *(int *)(lVar18 + 0x98) = iVar6 + 1;
    *puVar11 = 0x9e;
    puVar11[1] = iVar1;
    puVar11[2] = iVar2;
    puVar11[3] = iVar5;
    *(undefined8 *)(puVar11 + 4) = 0;
  }
  return;
}

