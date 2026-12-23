
void instrFunc(long *param_1,undefined8 param_2,long *param_3)

{
  u8 uVar1;
  ushort uVar2;
  int iVar3;
  int iVar4;
  c_int cVar5;
  int *piVar6;
  ulong *puVar7;
  long lVar8;
  ushort uVar9;
  int iVar10;
  int iVar11;
  undefined8 uVar12;
  uint uVar14;
  uint uVar13;
  ulong uVar15;
  int *piVar16;
  ulong uVar17;
  undefined8 *puVar18;
  int *piVar19;
  u8 *vl;
  u8 *vr;
  undefined8 uVar20;
  undefined8 uVar21;
  
  piVar19 = (int *)*param_3;
  piVar6 = (int *)param_3[1];
  uVar9 = *(ushort *)(piVar19 + 2);
  uVar2 = *(ushort *)(piVar6 + 2);
  uVar14 = (uint)uVar2;
  uVar13 = (uint)uVar2;
  uVar15 = 1L << ((ulong)uVar9 & 0x3f);
  uVar17 = 1L << ((ulong)uVar2 & 0x3f);
  if (((uVar15 | uVar17) & 0xaaaaaaaaaaaaaaaa) != 0) {
    return;
  }
  if (((uVar9 >> 1 & 1) == 0) || (*(char *)((long)piVar19 + 10) != '\x01')) {
    if ((uVar9 >> 4 & 1) == 0) {
      if ((uVar9 & 1) == 0) {
        iVar4 = valueBytes(piVar19,1);
        piVar6 = (int *)param_3[1];
        uVar2 = *(ushort *)(piVar6 + 2);
        uVar14 = (uint)uVar2;
        uVar13 = (uint)uVar2;
      }
      else {
        iVar4 = 0;
      }
    }
    else {
      iVar4 = piVar19[3];
      if ((uVar9 >> 0xe & 1) != 0) {
        iVar4 = *piVar19 + iVar4;
      }
    }
    if ((uVar2 >> 1 & 1) != 0) goto LAB_010e9604;
LAB_010e9620:
    if ((uVar13 >> 4 & 1) != 0) {
      iVar3 = piVar6[3];
      if ((uVar13 >> 0xe & 1) != 0) {
        iVar3 = *piVar6 + iVar3;
      }
      goto LAB_010e9654;
    }
    if ((uVar13 & 1) == 0) {
      iVar3 = valueBytes(piVar6,1);
      goto LAB_010e9654;
    }
LAB_010e9708:
    piVar6 = (int *)0x0;
    piVar19 = (int *)0x0;
    uVar17 = 1;
  }
  else {
    iVar4 = piVar19[3];
    if ((uVar2 >> 1 & 1) == 0) goto LAB_010e9620;
LAB_010e9604:
    uVar13 = uVar14;
    if (*(char *)((long)piVar6 + 10) != '\x01') goto LAB_010e9620;
    iVar3 = piVar6[3];
LAB_010e9654:
    if (iVar3 < 1) goto LAB_010e9708;
    uVar17 = uVar17 | uVar15;
    uVar15 = uVar17 & 0xfffefffffffefffe;
    if (uVar15 != 0) {
      puVar18 = (undefined8 *)*param_3;
      if ((uVar17 & 0x1000000010001) == 0) {
        if (puVar18 == (undefined8 *)0x0) {
LAB_010e97d4:
          vl = (u8 *)0x0;
        }
        else if ((((*(ushort *)(puVar18 + 1) ^ 0xffff) & 0x202) == 0) &&
                (*(char *)((long)puVar18 + 10) == '\x01')) {
          vl = (u8 *)puVar18[2];
        }
        else {
          if ((*(ushort *)(puVar18 + 1) & 1) != 0) goto LAB_010e97d4;
          vl = (u8 *)valueToText(puVar18,1);
        }
        lVar8 = param_3[1];
        if (lVar8 != 0) {
          if ((((*(ushort *)(lVar8 + 8) ^ 0xffff) & 0x202) == 0) &&
             (*(char *)(lVar8 + 10) == '\x01')) {
            vr = *(u8 **)(lVar8 + 0x10);
            if (vr != (u8 *)0x0) goto LAB_010e9764;
          }
          else if ((*(ushort *)(lVar8 + 8) & 1) == 0) {
            vr = (u8 *)valueToText(lVar8,1);
            goto joined_r0x010e9760;
          }
        }
        goto LAB_010e981c;
      }
      if (puVar18 == (undefined8 *)0x0) {
        piVar6 = (int *)0x0;
        piVar19 = (int *)0x0;
        goto LAB_010e9824;
      }
      iVar4 = sqlite3_initialize();
      if (iVar4 != 0) goto LAB_010e981c;
      piVar6 = (int *)sqlite3Malloc(0x38);
      if (piVar6 == (int *)0x0) goto LAB_010e9820;
      piVar6[0xc] = 0;
      piVar6[0xd] = 0;
      piVar6[6] = 0;
      piVar6[7] = 0;
      piVar6[4] = 0;
      piVar6[5] = 0;
      piVar6[10] = 0;
      piVar6[0xb] = 0;
      piVar6[8] = 0;
      piVar6[9] = 0;
      piVar6[2] = 0;
      piVar6[3] = 0;
      piVar6[0] = 0;
      piVar6[1] = 0;
      uVar21 = puVar18[1];
      uVar20 = *puVar18;
      uVar12 = puVar18[2];
      piVar6[10] = 0;
      piVar6[0xb] = 0;
      *(undefined8 *)(piVar6 + 2) = uVar21;
      *(undefined8 *)piVar6 = uVar20;
      uVar2 = *(ushort *)(piVar6 + 2);
      *(undefined8 *)(piVar6 + 4) = uVar12;
      uVar9 = uVar2 & 0xfbff;
      *(ushort *)(piVar6 + 2) = uVar9;
      if ((uVar2 & 0x12) == 0) {
LAB_010e9948:
        if ((((uVar9 ^ 0xffff) & 0x202) == 0) && (*(char *)((long)piVar6 + 10) == '\x01')) {
          vl = *(u8 **)(piVar6 + 4);
        }
        else {
          if ((uVar9 & 1) != 0) goto LAB_010e9820;
          vl = (u8 *)valueToText(piVar6,1);
        }
        if (vl != (u8 *)0x0) {
          uVar9 = *(ushort *)(piVar6 + 2);
          if (((uVar9 >> 1 & 1) == 0) || (*(char *)((long)piVar6 + 10) != '\x01')) {
            if ((uVar9 >> 4 & 1) == 0) {
              if ((uVar9 & 1) == 0) {
                iVar4 = valueBytes(piVar6,1);
              }
              else {
                iVar4 = 0;
              }
            }
            else {
              iVar4 = piVar6[3];
              if ((uVar9 >> 0xe & 1) != 0) {
                iVar4 = *piVar6 + iVar4;
              }
            }
          }
          else {
            iVar4 = piVar6[3];
          }
          puVar18 = (undefined8 *)param_3[1];
          if ((puVar18 != (undefined8 *)0x0) && (iVar3 = sqlite3_initialize(), iVar3 == 0)) {
            piVar19 = (int *)sqlite3Malloc(0x38);
            if (piVar19 == (int *)0x0) goto LAB_010e9824;
            piVar19[0xc] = 0;
            piVar19[0xd] = 0;
            piVar19[6] = 0;
            piVar19[7] = 0;
            piVar19[4] = 0;
            piVar19[5] = 0;
            piVar19[10] = 0;
            piVar19[0xb] = 0;
            piVar19[8] = 0;
            piVar19[9] = 0;
            piVar19[2] = 0;
            piVar19[3] = 0;
            piVar19[0] = 0;
            piVar19[1] = 0;
            uVar21 = puVar18[1];
            uVar20 = *puVar18;
            uVar12 = puVar18[2];
            piVar19[10] = 0;
            piVar19[0xb] = 0;
            *(undefined8 *)(piVar19 + 2) = uVar21;
            *(undefined8 *)piVar19 = uVar20;
            uVar2 = *(ushort *)(piVar19 + 2);
            *(undefined8 *)(piVar19 + 4) = uVar12;
            uVar9 = uVar2 & 0xfbff;
            *(ushort *)(piVar19 + 2) = uVar9;
            if ((uVar2 & 0x12) != 0) {
              *(ushort *)(piVar19 + 2) = uVar2 & 0xe3ff | 0x1000;
              iVar3 = sqlite3VdbeMemMakeWriteable(piVar19);
              piVar16 = piVar6;
              if (iVar3 != 0) goto LAB_010e96fc;
              uVar9 = *(ushort *)(piVar19 + 2);
            }
            if ((((uVar9 ^ 0xffff) & 0x202) == 0) && (*(char *)((long)piVar19 + 10) == '\x01')) {
              vr = *(u8 **)(piVar19 + 4);
            }
            else {
              if ((uVar9 & 1) != 0) goto LAB_010e9824;
              vr = (u8 *)valueToText(piVar19,1);
            }
            if (vr == (u8 *)0x0) goto LAB_010e9824;
            uVar9 = *(ushort *)(piVar19 + 2);
            if (((uVar9 >> 1 & 1) == 0) || (*(char *)((long)piVar19 + 10) != '\x01')) {
              if ((uVar9 >> 4 & 1) == 0) {
                if ((uVar9 & 1) == 0) {
                  iVar3 = valueBytes(piVar19,1);
                }
                else {
                  iVar3 = 0;
                }
              }
              else {
                iVar3 = piVar19[3];
                if ((uVar9 >> 0xe & 1) != 0) {
                  iVar3 = *piVar19 + iVar3;
                }
              }
            }
            else {
              iVar3 = piVar19[3];
            }
            goto LAB_010e9774;
          }
        }
      }
      else {
        *(ushort *)(piVar6 + 2) = uVar2 & 0xe3ff | 0x1000;
        iVar4 = sqlite3VdbeMemMakeWriteable(piVar6);
        if (iVar4 == 0) {
          uVar9 = *(ushort *)(piVar6 + 2);
          goto LAB_010e9948;
        }
        piVar16 = (int *)0x0;
        piVar19 = piVar6;
LAB_010e96fc:
        sqlite3ValueFree(piVar19);
        piVar6 = piVar16;
      }
LAB_010e9820:
      piVar19 = (int *)0x0;
LAB_010e9824:
      lVar8 = *param_1;
      if ((*(ushort *)(lVar8 + 8) & 0x2400) == 0) {
        *(undefined2 *)(lVar8 + 8) = 1;
      }
      else {
        vdbeMemClearExternAndSetNull();
        lVar8 = *param_1;
      }
      lVar8 = *(long *)(lVar8 + 0x28);
      *(undefined4 *)((long)param_1 + 0x24) = 7;
      if ((*(char *)(lVar8 + 99) == '\0') && (*(char *)(lVar8 + 100) == '\0')) {
        *(undefined1 *)(lVar8 + 99) = 1;
        if (0 < *(int *)(lVar8 + 0xdc)) {
          *(undefined4 *)(lVar8 + 400) = 1;
        }
        *(undefined2 *)(lVar8 + 0x19c) = 0;
        *(int *)(lVar8 + 0x198) = *(int *)(lVar8 + 0x198) + 1;
        if (*(long *)(lVar8 + 0x158) != 0) {
          *(undefined4 *)(*(long *)(lVar8 + 0x158) + 0x18) = 7;
        }
      }
      goto LAB_010e98a0;
    }
    vl = (u8 *)sqlite3_value_blob(*param_3);
    vr = (u8 *)sqlite3_value_blob(param_3[1]);
joined_r0x010e9760:
    if (vr == (u8 *)0x0) {
LAB_010e981c:
      piVar6 = (int *)0x0;
      goto LAB_010e9820;
    }
LAB_010e9764:
    piVar6 = (int *)0x0;
    piVar19 = (int *)0x0;
    if ((iVar4 != 0) && (vl == (u8 *)0x0)) goto LAB_010e9824;
LAB_010e9774:
    if (iVar4 < iVar3) {
      uVar17 = 0;
    }
    else {
      uVar1 = *vr;
      uVar13 = 1;
      do {
        if ((*vl == uVar1) && (cVar5 = bcmp(vl,vr,(long)iVar3), cVar5 == 0)) goto LAB_010e993c;
        uVar13 = uVar13 + 1;
        iVar10 = iVar4 + 1;
        do {
          iVar11 = iVar10;
          vl = vl + 1;
          if (uVar15 == 0) {
            iVar10 = iVar4;
            break;
          }
          iVar10 = iVar11 + -1;
        } while ((char)*vl < -0x40);
        iVar4 = iVar11 + -2;
      } while (iVar3 < iVar10);
      uVar13 = 0;
LAB_010e993c:
      uVar17 = (ulong)uVar13;
    }
  }
  puVar7 = (ulong *)*param_1;
  if ((puVar7[1] & 0x2400) == 0) {
    *puVar7 = uVar17;
    *(undefined2 *)(puVar7 + 1) = 4;
  }
  else {
    vdbeReleaseAndSetInt64();
  }
LAB_010e98a0:
  sqlite3ValueFree(piVar6);
  sqlite3ValueFree(piVar19);
  return;
}

