
void strftimeFunc(long *param_1,int param_2,long *param_3)

{
  long lVar1;
  undefined1 auVar2 [16];
  undefined4 uVar3;
  double dVar4;
  char cVar5;
  char cVar6;
  char cVar7;
  int iVar8;
  char *pcVar9;
  long lVar10;
  ulong uVar11;
  char cVar12;
  ulong uVar13;
  ulong uVar14;
  long in_FS_OFFSET;
  undefined4 uVar15;
  undefined4 uVar16;
  undefined4 uVar17;
  undefined4 uVar18;
  double dVar19;
  undefined1 local_c8 [16];
  uint local_b8;
  undefined4 local_b4;
  uint local_b0;
  ushort local_ac;
  long local_a8;
  undefined1 auStack_a0 [16];
  undefined4 uStack_90;
  undefined4 uStack_8c;
  double local_88;
  char cStack_80;
  undefined1 uStack_7f;
  char cStack_7e;
  char cStack_7d;
  undefined4 uStack_7c;
  long local_78;
  undefined4 uStack_70;
  undefined4 uStack_6c;
  undefined4 uStack_68;
  undefined4 uStack_64;
  undefined8 uStack_60;
  undefined1 local_58 [16];
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if ((param_2 != 0) && (lVar1 = *param_3, lVar1 != 0)) {
    if (((~*(ushort *)(lVar1 + 8) & 0x202) == 0) && (*(char *)(lVar1 + 10) == '\x01')) {
      pcVar9 = *(char **)(lVar1 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar1 + 8) & 1) != 0) goto LAB_0044d22c;
      pcVar9 = (char *)valueToText(lVar1,1);
    }
    if (pcVar9 != (char *)0x0) {
      local_a8 = 0;
      uStack_90 = 0;
      local_88 = 0.0;
      cStack_80 = '\0';
      cStack_7e = '\0';
      cStack_7d = '\0';
      auStack_a0 = (undefined1  [16])0x0;
      iVar8 = isDate(param_1,param_2 + -1,param_3 + 1,&local_a8);
      if (iVar8 == 0) {
        local_b8 = 0;
        local_c8 = (undefined1  [16])0x0;
        local_b0 = 0;
        local_b4 = *(undefined4 *)(*(long *)(*param_1 + 0x28) + 0x88);
        local_ac = 0;
        if (cStack_80 == '\0') {
          computeJD_part_0(&local_a8);
        }
        if (cStack_7e == '\0') {
          cStack_7e = '\0';
          computeYMD_part_0(&local_a8);
        }
        if (cStack_7d == '\0') {
          cStack_7d = '\0';
          computeHMS_part_0(&local_a8);
        }
        cVar7 = cStack_7d;
        cVar6 = cStack_7e;
        cVar5 = cStack_80;
        dVar4 = local_88;
        uVar3 = uStack_90;
        auVar2 = auStack_a0;
        lVar1 = local_a8;
        cVar12 = *pcVar9;
        if (cVar12 != '\0') {
          uVar15 = auStack_a0._0_4_;
          uVar16 = auStack_a0._4_4_;
          uVar17 = auStack_a0._8_4_;
          uVar18 = auStack_a0._12_4_;
          uVar14 = 0;
          uVar11 = 0;
          do {
            uVar13 = uVar11 + 1;
            if (cVar12 == '%') {
              if (uVar14 < uVar11) {
                sqlite3_str_append(local_c8,pcVar9 + uVar14,(int)uVar11 - (int)uVar14);
              }
              cVar12 = pcVar9[uVar13];
              uVar13 = uVar11 + 2;
              switch(cVar12) {
              case '%':
                uVar11 = (ulong)local_b0;
                if (uVar11 + 1 < (ulong)local_b8) {
                  local_b0 = local_b0 + 1;
                  *(undefined1 *)(local_c8._8_8_ + uVar11) = 0x25;
                }
                else {
                  iVar8 = sqlite3StrAccumEnlarge(local_c8,1);
                  if (0 < iVar8) {
                    do {
                      uVar11 = (ulong)local_b0;
                      local_b0 = local_b0 + 1;
                      *(undefined1 *)(local_c8._8_8_ + uVar11) = 0x25;
                      iVar8 = iVar8 + -1;
                    } while (iVar8 != 0);
                  }
                }
                break;
              default:
                if (((local_ac & 0x400) != 0) && (local_c8._8_8_ != 0)) {
                  sqlite3DbFreeNN(local_c8._0_8_);
                }
                goto LAB_0044d22c;
              case 'H':
                sqlite3_str_appendf(local_c8,&DAT_004b7aef,uVar18);
                break;
              case 'J':
                sqlite3_str_appendf((double)lVar1 / 86400000.0,local_c8,"%.16g");
                break;
              case 'M':
                sqlite3_str_appendf(local_c8,&DAT_004b7aef,uVar3);
                break;
              case 'S':
                sqlite3_str_appendf(local_c8,&DAT_004b7aef,(int)dVar4);
                break;
              case 'W':
              case 'j':
                uStack_60 = CONCAT44(uStack_8c,uVar3);
                local_58[8] = cVar5;
                local_58._0_8_ = dVar4;
                local_58[9] = uStack_7f;
                local_58[10] = cVar6;
                local_58[0xb] = cVar7;
                local_58._12_4_ = uStack_7c;
                uStack_6c = 1;
                uStack_68 = 1;
                local_a8 = lVar1;
                auStack_a0 = auVar2;
                uStack_90 = uVar3;
                local_88 = dVar4;
                cStack_80 = cVar5;
                cStack_7e = cVar6;
                cStack_7d = cVar7;
                local_78 = lVar1;
                uStack_70 = uVar15;
                uStack_64 = uVar18;
                computeJD_part_0(&local_78);
                iVar8 = (int)(((lVar1 - local_78) + 43200000) / 86400000);
                if (cVar12 == 'W') {
                  lVar10 = (lVar1 + 43200000) / 86400000;
                  sqlite3_str_appendf(local_c8,&DAT_004b7aef,
                                      ((iVar8 + 7) - ((int)lVar10 + (int)(lVar10 / 7) * -7)) / 7);
                }
                else {
                  sqlite3_str_appendf(local_c8,&DAT_004b7ab7,iVar8 + 1);
                }
                break;
              case 'Y':
                sqlite3_str_appendf(local_c8,&DAT_004b7ac2,uVar15);
                break;
              case 'd':
                sqlite3_str_appendf(local_c8,&DAT_004b7aef,uVar17);
                break;
              case 'f':
                dVar19 = 59.999;
                if (dVar4 <= 59.999) {
                  dVar19 = dVar4;
                }
                sqlite3_str_appendf(dVar19,local_c8,"%06.3f");
                break;
              case 'm':
                sqlite3_str_appendf(local_c8,&DAT_004b7aef,uVar16);
                break;
              case 's':
                sqlite3_str_appendf(local_c8,"%lld",lVar1 / 1000 + -0x3118a36940);
                break;
              case 'w':
                uVar11 = (ulong)local_b0;
                if (uVar11 + 1 < (ulong)local_b8) {
                  local_b0 = local_b0 + 1;
                  lVar10 = ((lVar1 + 0x7b98a00) / 86400000 + (lVar1 + 0x7b98a00 >> 0x3f)) -
                           (lVar1 + 0x7b98a00 >> 0x3f);
                  *(char *)(local_c8._8_8_ + uVar11) = (char)lVar10 + (char)(lVar10 / 7) * -7 + '0';
                }
                else {
                  iVar8 = sqlite3StrAccumEnlarge(local_c8,1);
                  if (0 < iVar8) {
                    lVar10 = (lVar1 + 0x7b98a00) / 86400000;
                    cVar12 = (char)lVar10 + (char)(lVar10 / 7) * -7 + '0';
                    *(char *)(local_c8._8_8_ + (ulong)local_b0) = cVar12;
                    while( true ) {
                      iVar8 = iVar8 + -1;
                      local_b0 = local_b0 + 1;
                      if (iVar8 == 0) break;
                      *(char *)(local_c8._8_8_ + (ulong)local_b0) = cVar12;
                    }
                  }
                }
              }
              uVar14 = uVar13;
            }
            else {
            }
            cVar12 = pcVar9[uVar13];
            uVar11 = uVar13;
          } while (cVar12 != '\0');
          if (uVar14 < uVar13) {
            sqlite3_str_append(local_c8,pcVar9 + uVar14,(int)uVar13 - (int)uVar14);
          }
        }
        sqlite3ResultStrAccum(param_1,local_c8);
      }
    }
  }
LAB_0044d22c:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

