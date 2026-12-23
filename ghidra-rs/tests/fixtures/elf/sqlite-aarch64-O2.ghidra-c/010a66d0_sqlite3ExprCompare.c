
undefined4 sqlite3ExprCompare(undefined8 *param_1,byte *param_2,byte *param_3,ulong param_4)

{
  byte bVar1;
  ushort uVar2;
  short sVar3;
  uint uVar4;
  ushort uVar5;
  long lVar6;
  uint uVar7;
  int iVar8;
  undefined8 *puVar9;
  byte bVar10;
  undefined4 uVar11;
  undefined8 uVar12;
  ulong uVar13;
  byte *__s1;
  long *plVar14;
  byte *pbVar15;
  uint uVar16;
  uint uVar17;
  long lVar18;
  long lVar19;
  undefined8 uVar20;
  long local_58;
  
  if ((param_2 == (byte *)0x0) || (param_3 == (byte *)0x0)) {
    uVar11 = 0;
    if (param_3 != param_2) {
      uVar11 = 2;
    }
    return uVar11;
  }
  if ((param_1 == (undefined8 *)0x0) || (*param_2 != 0x9b)) goto LAB_010a6868;
  param_4 = param_4 & 0xffffffff;
  local_58 = 0;
  valueFromExpr(*param_1,param_3,1,0x41,&local_58);
  lVar6 = local_58;
  if (local_58 == 0) goto LAB_010a6868;
  sVar3 = *(short *)(param_2 + 0x30);
  plVar14 = (long *)param_1[0x25];
  uVar7 = 0x80000000;
  if (sVar3 < 0x20) {
    uVar7 = 1 << (ulong)((int)sVar3 - 1U & 0x1f);
  }
  *(uint *)(param_1[2] + 0x11c) = uVar7 | *(uint *)(param_1[2] + 0x11c);
  if ((plVar14 != (long *)0x0) &&
     (lVar19 = plVar14[0x11] + (long)(int)sVar3 * 0x38, (*(ushort *)(lVar19 + -0x30) & 1) == 0)) {
    lVar18 = *plVar14;
    if (lVar18 == 0) {
      puVar9 = (undefined8 *)sqlite3Malloc(0x38);
    }
    else {
      puVar9 = (undefined8 *)sqlite3DbMallocRawNN(lVar18,0x38);
    }
    if (puVar9 != (undefined8 *)0x0) {
      puVar9[1] = 0;
      *puVar9 = 0;
      puVar9[3] = 0;
      puVar9[2] = 0;
      puVar9[5] = 0;
      puVar9[4] = 0;
      puVar9[5] = lVar18;
      puVar9[6] = 0;
      *(undefined2 *)(puVar9 + 1) = 1;
      uVar20 = *(undefined8 *)(lVar19 + -0x38);
      uVar12 = *(undefined8 *)(lVar19 + -0x28);
      puVar9[1] = *(undefined8 *)(lVar19 + -0x30);
      *puVar9 = uVar20;
      uVar2 = *(ushort *)(puVar9 + 1);
      puVar9[2] = uVar12;
      uVar7 = uVar2 & 0xfffffbff;
      uVar13 = (ulong)uVar7;
      uVar5 = (ushort)uVar7;
      *(ushort *)(puVar9 + 1) = uVar5;
      if (((uVar2 & 0x12) != 0) && ((*(ushort *)(lVar19 + -0x30) >> 0xb & 1) == 0)) {
        *(ushort *)(puVar9 + 1) = uVar5 | 0x1000;
        sqlite3VdbeMemMakeWriteable(puVar9);
        uVar13 = (ulong)*(ushort *)(puVar9 + 1);
      }
      if ((1L << (uVar13 & 0x3f) & 0x4000400040004U) != 0) {
        if ((((uint)uVar13 ^ 0xffffffff) & 0x202) == 0) {
          if (((uVar13 & 1) == 0) && (*(char *)((long)puVar9 + 10) != '\x01')) goto LAB_010a6b74;
        }
        else if ((uVar13 & 1) == 0) {
LAB_010a6b74:
          valueToText(puVar9,1);
        }
      }
      iVar8 = sqlite3MemCompare(puVar9,lVar6,0);
      sqlite3ValueFree(lVar6);
      sqlite3ValueFree(puVar9);
      if (iVar8 == 0) {
        return 0;
      }
      goto LAB_010a6868;
    }
  }
  sqlite3ValueFree(lVar6);
  sqlite3ValueFree(0);
LAB_010a6868:
  uVar7 = *(uint *)(param_2 + 4);
  uVar17 = *(uint *)(param_3 + 4);
  uVar4 = uVar17 | uVar7;
  if ((uVar4 >> 10 & 1) != 0) {
    if (((uVar7 & uVar17) >> 10 & 1) == 0) {
      return 2;
    }
    if (*(int *)(param_2 + 8) == *(int *)(param_3 + 8)) {
      return 0;
    }
    return 2;
  }
  bVar1 = *param_2;
  bVar10 = *param_3;
  if ((bVar1 == 0x47) || (bVar1 != bVar10)) {
    if (bVar1 == 0x70) {
      param_4 = param_4 & 0xffffffff;
      uVar7 = sqlite3ExprCompare(param_1,*(undefined8 *)(param_2 + 0x10));
      if (uVar7 < 2) {
        return 1;
      }
      bVar10 = *param_3;
    }
    if ((bVar10 == 0x70) &&
       (uVar7 = sqlite3ExprCompare(param_1,param_2,*(undefined8 *)(param_3 + 0x10),param_4),
       uVar7 < 2)) {
      return 1;
    }
  }
  else {
    __s1 = *(byte **)(param_2 + 8);
    if (__s1 != (byte *)0x0) {
      if (bVar1 < 0xa7) {
        if (bVar1 == 0x70) {
          pbVar15 = *(byte **)(param_3 + 8);
          if (pbVar15 == (byte *)0x0) {
            return 2;
          }
          do {
            uVar16 = (uint)*__s1;
            if (uVar16 == *pbVar15) {
              if (uVar16 == 0) goto LAB_010a6a20;
            }
            else if (sqlite3UpperToLower[uVar16] != sqlite3UpperToLower[(uint)*pbVar15]) {
              return 2;
            }
            __s1 = __s1 + 1;
            pbVar15 = pbVar15 + 1;
          } while( true );
        }
        if (bVar1 == 0x78) {
          return 0;
        }
      }
      else if ((bVar1 == 0xab) || (bVar1 == 0xa7)) {
        pbVar15 = *(byte **)(param_3 + 8);
        do {
          uVar16 = (uint)*__s1;
          if (uVar16 == *pbVar15) {
            if (uVar16 == 0) {
              if ((uVar17 >> 0x18 & 1) != (uVar7 & 0x1000000) >> 0x18) {
                return 2;
              }
              if ((uVar7 & 0x1000000) != 0) {
                param_4 = param_4 & 0xffffffff;
                iVar8 = sqlite3WindowCompare
                                  (param_1,*(undefined8 *)(param_2 + 0x40),
                                   *(undefined8 *)(param_3 + 0x40),1);
                if (iVar8 != 0) {
                  return 2;
                }
                uVar7 = *(uint *)(param_2 + 4);
                uVar17 = *(uint *)(param_3 + 4);
              }
              goto LAB_010a6a20;
            }
          }
          else if (sqlite3UpperToLower[uVar16] != sqlite3UpperToLower[(uint)*pbVar15]) {
            return 2;
          }
          __s1 = __s1 + 1;
          pbVar15 = pbVar15 + 1;
        } while( true );
      }
      if (((*(char **)(param_3 + 8) != (char *)0x0) && (bVar1 != 0xa6)) && (bVar1 != 0xa8)) {
        param_4 = param_4 & 0xffffffff;
        iVar8 = strcmp((char *)__s1,*(char **)(param_3 + 8));
        if (iVar8 != 0) {
          return 2;
        }
      }
    }
LAB_010a6a20:
    if (((uVar17 ^ uVar7) & 0x202) == 0) {
      if ((uVar4 >> 0xe & 1) != 0) {
        return 0;
      }
      if ((uVar4 >> 0xb & 1) == 0) {
        if ((uVar4 >> 3 & 1) == 0) {
          param_4 = param_4 & 0xffffffff;
          iVar8 = sqlite3ExprCompare(param_1,*(undefined8 *)(param_2 + 0x10),
                                     *(undefined8 *)(param_3 + 0x10));
          if (iVar8 != 0) {
            return 2;
          }
        }
        iVar8 = sqlite3ExprCompare(param_1,*(undefined8 *)(param_2 + 0x18),
                                   *(undefined8 *)(param_3 + 0x18));
        if ((iVar8 == 0) &&
           (iVar8 = sqlite3ExprListCompare
                              (*(undefined8 *)(param_2 + 0x20),*(undefined8 *)(param_3 + 0x20),
                               param_4 & 0xffffffff), iVar8 == 0)) {
          bVar1 = *param_2;
          if (bVar1 == 0x74) {
            return 0;
          }
          if (bVar1 == 0xa9) {
            return 0;
          }
          if ((uVar4 >> 0xd & 1) != 0) {
            return 0;
          }
          if ((*(short *)(param_2 + 0x30) == *(short *)(param_3 + 0x30)) &&
             ((bVar1 != 0xae || (param_2[2] == param_3[2])))) {
            if (bVar1 == 0x31) {
              return 0;
            }
            if (*(int *)(param_2 + 0x2c) == (int)param_4) {
              return 0;
            }
            if (*(int *)(param_2 + 0x2c) == *(int *)(param_3 + 0x2c)) {
              return 0;
            }
          }
        }
      }
    }
  }
  return 2;
}

