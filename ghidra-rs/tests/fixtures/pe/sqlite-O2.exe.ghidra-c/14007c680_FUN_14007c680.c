
char FUN_14007c680(longlong *param_1,byte *param_2,byte *param_3,ulonglong param_4)

{
  longlong lVar1;
  byte bVar2;
  ushort uVar3;
  double dVar4;
  double dVar5;
  char *_Str1;
  double *pdVar6;
  char cVar7;
  byte bVar8;
  short sVar9;
  uint uVar10;
  int iVar11;
  double *pdVar12;
  undefined7 extraout_var;
  undefined7 extraout_var_00;
  undefined7 extraout_var_01;
  undefined7 extraout_var_02;
  undefined8 uVar13;
  ulonglong uVar14;
  uint uVar15;
  uint uVar16;
  longlong lVar17;
  double *local_58;
  byte *local_50;
  uint local_44;
  
  if ((param_2 == (byte *)0x0) || (param_3 == (byte *)0x0)) {
    return (param_3 != param_2) * '\x02';
  }
  if ((param_1 == (longlong *)0x0) || (*param_2 != 0x9b)) goto LAB_14007c847;
  local_44 = (uint)param_4;
  local_58 = (double *)0x0;
  local_50 = param_3;
  FUN_14007b360(*param_1,param_3,CONCAT71((int7)((ulonglong)param_3 >> 8),1),
                (int)CONCAT71((int7)(param_4 >> 8),0x41),&local_58);
  pdVar6 = local_58;
  if (local_58 != (double *)0x0) {
    sVar9 = (short)*(undefined4 *)(param_2 + 0x30);
    uVar10 = 0x80000000;
    if (sVar9 < 0x20) {
      uVar10 = 1 << ((char)*(undefined4 *)(param_2 + 0x30) - 1U & 0x1f);
    }
    *(uint *)(param_1[2] + 0x11c) = *(uint *)(param_1[2] + 0x11c) | uVar10;
    pdVar12 = (double *)param_1[0x25];
    if (pdVar12 != (double *)0x0) {
      dVar4 = pdVar12[0x11];
      lVar17 = (longlong)sVar9 * 0x38;
      if ((*(byte *)((longlong)dVar4 + -0x30 + lVar17) & 1) == 0) {
        dVar5 = *pdVar12;
        if (dVar5 == 0.0) {
          pdVar12 = (double *)FUN_140002c10(0x38);
        }
        else {
          pdVar12 = (double *)FUN_14001cfd0((longlong)dVar5,0x38);
        }
        if (pdVar12 != (double *)0x0) {
          lVar1 = (longlong)dVar4 + lVar17;
          *pdVar12 = 0.0;
          pdVar12[1] = 0.0;
          pdVar12[4] = 0.0;
          pdVar12[5] = 0.0;
          pdVar12[2] = 0.0;
          pdVar12[3] = 0.0;
          pdVar12[6] = 0.0;
          *(undefined2 *)(pdVar12 + 1) = 1;
          pdVar12[5] = dVar5;
          dVar5 = *(double *)(lVar1 + -0x30);
          *pdVar12 = *(double *)(lVar1 + -0x38);
          pdVar12[1] = dVar5;
          pdVar12[2] = *(double *)(lVar1 + -0x28);
          uVar3 = *(ushort *)(pdVar12 + 1);
          uVar10 = uVar3 & 0xfbff;
          *(ushort *)(pdVar12 + 1) = (ushort)uVar10;
          if (((uVar3 & 0x12) != 0) && ((*(byte *)((longlong)dVar4 + lVar17 + -0x2f) & 8) == 0)) {
            *(ushort *)(pdVar12 + 1) = (ushort)uVar10 | 0x1000;
            FUN_14000d550((longlong *)pdVar12);
            uVar10 = (uint)*(ushort *)(pdVar12 + 1);
          }
          if ((0x4000400040004U >> ((ulonglong)uVar10 & 0x3f) & 1) != 0) {
            if ((~uVar10 & 0x202) == 0) {
              if (((uVar10 & 1) == 0) && (*(char *)((longlong)pdVar12 + 10) != '\x01')) {
LAB_14007cbb7:
                FUN_140033110((ulonglong *)pdVar12,1);
              }
            }
            else if ((uVar10 & 1) == 0) goto LAB_14007cbb7;
          }
          uVar14 = FUN_14003fd90(pdVar12,pdVar6,0);
          FUN_14000d600((longlong *)pdVar6);
          FUN_14000d600((longlong *)pdVar12);
          param_4 = (ulonglong)local_44;
          param_3 = local_50;
          if ((int)uVar14 == 0) {
            return '\0';
          }
          goto LAB_14007c847;
        }
      }
    }
    FUN_14000d600((longlong *)pdVar6);
    FUN_14000d600((longlong *)0x0);
  }
  param_4 = (ulonglong)local_44;
  param_3 = local_50;
LAB_14007c847:
  uVar10 = *(uint *)(param_2 + 4);
  uVar16 = *(uint *)(param_3 + 4);
  uVar15 = uVar16 | uVar10;
  if ((uVar15 & 0x400) == 0) {
    bVar2 = *param_2;
    bVar8 = *param_3;
    if (bVar2 == 0x47 || bVar2 != bVar8) {
      if (bVar2 == 0x70) {
        cVar7 = FUN_14007c680(param_1,*(byte **)(param_2 + 0x10),param_3,param_4);
        if ((uint)CONCAT71(extraout_var,cVar7) < 2) {
          return '\x01';
        }
        param_4 = param_4 & 0xffffffff;
        bVar8 = *param_3;
      }
      if ((bVar8 == 0x70) &&
         (cVar7 = FUN_14007c680(param_1,param_2,*(byte **)(param_3 + 0x10),param_4),
         (uint)CONCAT71(extraout_var_00,cVar7) < 2)) {
        return '\x01';
      }
    }
    else {
      _Str1 = *(char **)(param_2 + 8);
      if (_Str1 != (char *)0x0) {
        if (bVar2 < 0xa7) {
          if (bVar2 == 0x70) {
            if (*(longlong *)(param_3 + 8) == 0) {
              return '\x02';
            }
            lVar17 = 0;
            do {
              bVar2 = _Str1[lVar17];
              bVar8 = *(byte *)(*(longlong *)(param_3 + 8) + lVar17);
              if (bVar2 == bVar8) {
                if ((ulonglong)bVar2 == 0) goto LAB_14007caa7;
              }
              else if ((&DAT_1400fd2b0)[bVar2] != (&DAT_1400fd2b0)[bVar8]) {
                return '\x02';
              }
              lVar17 = lVar17 + 1;
            } while( true );
          }
          if (bVar2 == 0x78) {
            return '\0';
          }
        }
        else if ((bVar2 == 0xab) || (bVar2 == 0xa7)) {
          lVar17 = 0;
          do {
            bVar2 = _Str1[lVar17];
            if (bVar2 == *(byte *)(*(longlong *)(param_3 + 8) + lVar17)) {
              if ((ulonglong)bVar2 == 0) {
                if ((uVar10 & 0x1000000) >> 0x18 != (uint)((uVar16 >> 0x18 & 1) != 0)) {
                  return '\x02';
                }
                if ((uVar10 & 0x1000000) != 0) {
                  param_4 = param_4 & 0xffffffff;
                  uVar13 = FUN_14007cc00(param_1,*(longlong *)(param_2 + 0x40),
                                         *(longlong *)(param_3 + 0x40),1);
                  if ((int)uVar13 != 0) {
                    return '\x02';
                  }
                  uVar10 = *(uint *)(param_2 + 4);
                  uVar16 = *(uint *)(param_3 + 4);
                }
                goto LAB_14007caa7;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar2] !=
                     (&DAT_1400fd2b0)[*(byte *)(*(longlong *)(param_3 + 8) + lVar17)]) {
              return '\x02';
            }
            lVar17 = lVar17 + 1;
          } while( true );
        }
        if (((*(char **)(param_3 + 8) != (char *)0x0) && (bVar2 != 0xa6)) && (bVar2 != 0xa8)) {
          param_4 = param_4 & 0xffffffff;
          iVar11 = strcmp(_Str1,*(char **)(param_3 + 8));
          if (iVar11 != 0) {
            return '\x02';
          }
        }
      }
LAB_14007caa7:
      if (((uVar16 ^ uVar10) & 0x202) != 0) {
        return '\x02';
      }
      if ((uVar15 & 0x4000) != 0) {
        return '\0';
      }
      if ((uVar15 & 0x800) != 0) {
        return '\x02';
      }
      if ((uVar15 & 8) == 0) {
        cVar7 = FUN_14007c680(param_1,*(byte **)(param_2 + 0x10),*(byte **)(param_3 + 0x10),param_4)
        ;
        param_4 = param_4 & 0xffffffff;
        if ((int)CONCAT71(extraout_var_01,cVar7) != 0) {
          return '\x02';
        }
      }
      cVar7 = FUN_14007c680(param_1,*(byte **)(param_2 + 0x18),*(byte **)(param_3 + 0x18),param_4);
      if ((int)CONCAT71(extraout_var_02,cVar7) == 0) {
        uVar13 = FUN_14007cd10(*(int **)(param_2 + 0x20),*(int **)(param_3 + 0x20),(uint)param_4);
        if ((int)uVar13 == 0) {
          bVar2 = *param_2;
          if (((bVar2 != 0x74) && (bVar2 != 0xa9)) && ((uVar15 & 0x2000) == 0)) {
            if (*(short *)(param_2 + 0x30) != *(short *)(param_3 + 0x30)) {
              return '\x02';
            }
            if ((bVar2 == 0xae) && (param_2[2] != param_3[2])) {
              return '\x02';
            }
            if (((bVar2 != 0x31) && (*(uint *)(param_2 + 0x2c) != (uint)param_4)) &&
               (*(uint *)(param_2 + 0x2c) != *(uint *)(param_3 + 0x2c))) {
              return '\x02';
            }
          }
          return '\0';
        }
      }
    }
  }
  else if (((uVar10 & uVar16 & 0x400) != 0) && (*(int *)(param_2 + 8) == *(int *)(param_3 + 8))) {
    return '\0';
  }
  return '\x02';
}

