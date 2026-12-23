
/* WARNING: Type propagation algorithm not settling */

uint patternCompare(byte *param_1,byte *param_2,byte *param_3,uint param_4)

{
  byte *pbVar1;
  byte bVar2;
  bool bVar3;
  bool bVar4;
  byte *pbVar5;
  size_t sVar6;
  uint uVar7;
  ulong uVar8;
  byte *pbVar9;
  bool bVar10;
  ulong uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  byte *pbVar15;
  byte bVar16;
  char local_5c;
  undefined1 local_5b;
  undefined1 local_5a;
  byte *local_58;
  
  bVar16 = param_3[3];
  pbVar9 = (byte *)0x0;
LAB_01040f8c:
  do {
    local_58 = param_1 + 1;
    bVar2 = *param_1;
    uVar12 = (uint)bVar2;
    uVar7 = (uint)param_3[1];
    param_1 = local_58;
    if ((char)bVar2 < '\0') {
      if (bVar2 < 0xc0) goto LAB_01041000;
      uVar12 = (uint)(byte)sqlite3_db_config_aFlagOp[(ulong)uVar12 + 0x60];
      bVar2 = *local_58;
      while ((char)bVar2 < -0x40) {
        param_1 = param_1 + 1;
        uVar12 = (int)(char)bVar2 & 0x3fU | uVar12 << 6;
        bVar2 = *param_1;
      }
      uVar8 = 0xfffd;
      if (((uVar12 >> 1 != 0x7fff) && (0x7f < uVar12)) && ((uVar12 & 0xfffff800) != 0xd800))
      goto LAB_01040f9c;
    }
    else {
LAB_01040f9c:
      local_58 = param_1;
      if (uVar12 == 0) {
        return (uint)(*param_2 != 0);
      }
LAB_01041000:
      if (uVar12 == *param_3) break;
      uVar8 = (ulong)uVar12;
      param_1 = local_58;
    }
    if ((uint)uVar8 == param_4) {
      if (param_3[2] != 0) {
        pbVar15 = param_2 + 1;
        bVar2 = *param_2;
        uVar12 = (uint)bVar2;
        if (bVar2 < 0xc0) {
LAB_01041074:
          uVar7 = uVar12;
          if (uVar12 == 0) {
            return 1;
          }
        }
        else {
          uVar12 = (uint)(byte)sqlite3_db_config_aFlagOp[(ulong)(uint)bVar2 + 0x60];
          bVar2 = *pbVar15;
          while ((char)bVar2 < -0x40) {
            pbVar15 = pbVar15 + 1;
            uVar12 = (int)(char)bVar2 & 0x3fU | uVar12 << 6;
            bVar2 = *pbVar15;
          }
          uVar7 = 0xfffd;
          if (((uVar12 >> 1 != 0x7fff) && (0x7f < uVar12)) && ((uVar12 & 0xfffff800) != 0xd800))
          goto LAB_01041074;
        }
        pbVar5 = param_1 + 1;
        bVar2 = *param_1;
        uVar12 = (uint)bVar2;
        if (0xbf < bVar2) {
          uVar12 = (uint)(byte)sqlite3_db_config_aFlagOp[(ulong)(uint)bVar2 + 0x60];
          bVar2 = *pbVar5;
          while ((char)bVar2 < -0x40) {
            pbVar5 = pbVar5 + 1;
            uVar12 = (int)(char)bVar2 & 0x3fU | uVar12 << 6;
            bVar2 = *pbVar5;
          }
          bVar10 = false;
          uVar13 = 0xfffd;
          if ((uVar12 >> 1 == 0x7fff) || (uVar12 < 0x80)) {
            bVar4 = false;
            goto LAB_01041204;
          }
          bVar4 = false;
          if ((uVar12 & 0xfffff800) == 0xd800) goto LAB_01041204;
        }
        if (uVar12 == 0x5e) {
          pbVar1 = pbVar5 + 1;
          uVar12 = (uint)*pbVar5;
          pbVar5 = pbVar1;
          if (uVar12 < 0xc0) {
            bVar3 = true;
          }
          else {
            uVar12 = (uint)(byte)sqlite3_db_config_aFlagOp[(ulong)uVar12 + 0x60];
            bVar2 = *pbVar1;
            while ((char)bVar2 < -0x40) {
              pbVar5 = pbVar5 + 1;
              uVar12 = (int)(char)bVar2 & 0x3fU | uVar12 << 6;
              bVar2 = *pbVar5;
            }
            bVar4 = false;
            uVar13 = 0xfffd;
            bVar10 = true;
            if ((uVar12 >> 1 == 0x7fff) || (uVar12 < 0x80)) goto LAB_01041204;
            bVar3 = true;
            if ((uVar12 & 0xfffff800) == 0xd800) goto LAB_01041204;
          }
        }
        else {
          bVar3 = false;
        }
        bVar10 = bVar3;
        uVar13 = uVar12;
        if (uVar13 == 0x5d) {
          pbVar1 = pbVar5 + 1;
          bVar4 = uVar7 == 0x5d;
          bVar2 = *pbVar5;
          uVar13 = (uint)bVar2;
          pbVar5 = pbVar1;
          if (0xbf < bVar2) {
            uVar12 = (uint)(byte)sqlite3_db_config_aFlagOp[(ulong)(uint)bVar2 + 0x60];
            bVar2 = *pbVar1;
            while ((char)bVar2 < -0x40) {
              pbVar5 = pbVar5 + 1;
              uVar12 = (int)(char)bVar2 & 0x3fU | uVar12 << 6;
              bVar2 = *pbVar5;
            }
            uVar13 = 0xfffd;
            if ((0x7f < uVar12 && uVar12 >> 1 != 0x7fff) && uVar12 >> 0xb != 0x1b) {
              uVar13 = uVar12;
            }
          }
        }
        else {
          bVar4 = false;
        }
LAB_01041204:
        uVar12 = 0;
        param_1 = pbVar5;
LAB_01041224:
        if (uVar13 == 0x2d) {
          bVar2 = *param_1;
          uVar8 = (ulong)bVar2;
          if (((bVar2 == 0x5d) || (uVar12 == 0)) || (bVar2 == 0)) goto LAB_01041248;
          param_1 = param_1 + 1;
          if (0xbf < bVar2) {
            uVar13 = (uint)(byte)sqlite3_db_config_aFlagOp[uVar8 + 0x60];
            bVar2 = *param_1;
            while ((char)bVar2 < -0x40) {
              param_1 = param_1 + 1;
              uVar13 = (int)(char)bVar2 & 0x3fU | uVar13 << 6;
              bVar2 = *param_1;
            }
            uVar14 = 0xfffd;
            if ((0x7f < uVar13 && uVar13 >> 1 != 0x7fff) && uVar13 >> 0xb != 0x1b) {
              uVar14 = uVar13;
            }
            uVar8 = (ulong)uVar14;
          }
          bVar3 = uVar12 <= uVar7;
          uVar12 = 0;
          if (uVar7 <= (uint)uVar8 && bVar3) {
            bVar4 = true;
          }
        }
        else {
          if (uVar13 == 0) {
            return 1;
          }
          if (uVar13 == 0x5d) goto LAB_010412fc;
LAB_01041248:
          uVar12 = uVar13;
          if (uVar7 == uVar13) {
            bVar4 = true;
          }
        }
        pbVar5 = param_1 + 1;
        uVar13 = (uint)*param_1;
        param_1 = pbVar5;
        if (0xbf < uVar13) {
          uVar8 = (ulong)(byte)sqlite3_db_config_aFlagOp[(ulong)uVar13 + 0x60];
          bVar2 = *pbVar5;
          while (uVar14 = (uint)uVar8, (char)bVar2 < -0x40) {
            param_1 = param_1 + 1;
            uVar8 = (ulong)((int)(char)bVar2 & 0x3fU | uVar14 << 6);
            bVar2 = *param_1;
          }
          uVar13 = 0xfffd;
          if ((0x7f < uVar14 && (int)(uVar8 >> 1) != 0x7fff) && uVar14 >> 0xb != 0x1b) {
            uVar13 = uVar14;
          }
        }
        goto LAB_01041224;
      }
      pbVar9 = param_1 + 1;
      bVar2 = *param_1;
      uVar12 = (uint)bVar2;
      param_1 = pbVar9;
      if (0xbf < bVar2) {
        uVar12 = (uint)(byte)sqlite3_db_config_aFlagOp[(ulong)(uint)bVar2 + 0x60];
        bVar2 = *pbVar9;
        while ((char)bVar2 < -0x40) {
          param_1 = param_1 + 1;
          uVar12 = (int)(char)bVar2 & 0x3fU | uVar12 << 6;
          bVar2 = *param_1;
        }
        uVar8 = 0xfffd;
        pbVar9 = param_1;
        if (((uVar12 >> 1 == 0x7fff) || (uVar12 < 0x80)) || ((uVar12 & 0xfffff800) == 0xd800))
        goto LAB_01041390;
      }
      uVar8 = (ulong)uVar12;
      pbVar9 = param_1;
      if (uVar12 == 0) {
        return 1;
      }
    }
LAB_01041390:
    pbVar15 = param_2 + 1;
    bVar2 = *param_2;
    uVar11 = (ulong)bVar2;
    param_2 = pbVar15;
    if (0xbf < bVar2) {
      uVar12 = (uint)(byte)sqlite3_db_config_aFlagOp[(ulong)(uint)bVar2 + 0x60];
      bVar2 = *pbVar15;
      while ((char)bVar2 < -0x40) {
        param_2 = param_2 + 1;
        uVar12 = (int)(char)bVar2 & 0x3fU | uVar12 << 6;
        bVar2 = *param_2;
      }
      uVar13 = 0xfffd;
      if ((0x7f < uVar12 && uVar12 >> 1 != 0x7fff) && uVar12 >> 0xb != 0x1b) {
        uVar13 = uVar12;
      }
      uVar11 = (ulong)uVar13;
    }
    uVar12 = (uint)uVar8;
    uVar13 = (uint)uVar11;
    if ((uVar12 != uVar13) &&
       (((bVar16 == 0 || (0x7f < (uVar13 | uVar12))) ||
        (sqlite3UpperToLower[uVar8 & 0xff] != sqlite3UpperToLower[uVar11 & 0xff])))) {
      if (uVar12 != uVar7) {
        return 1;
      }
      if (uVar13 == 0) {
        return 1;
      }
      if (param_1 == pbVar9) {
        return 1;
      }
    }
  } while( true );
LAB_01041468:
  do {
    pbVar9 = local_58 + 1;
    uVar12 = (uint)*local_58;
    local_58 = pbVar9;
    if (0xbf < uVar12) {
      bVar2 = *pbVar9;
      uVar13 = (uint)(byte)sqlite3_db_config_aFlagOp[(ulong)uVar12 + 0x60];
      if ((char)bVar2 < -0x40) {
        do {
          uVar12 = (uint)(char)bVar2;
          pbVar9 = pbVar9 + 1;
          bVar2 = *pbVar9;
          uVar13 = uVar12 & 0x3f | uVar13 << 6;
        } while ((char)bVar2 < -0x40);
        local_58 = pbVar9;
      }
      uVar12 = 0xfffd;
      if ((0x7f < uVar13 && uVar13 >> 1 != 0x7fff) && uVar13 >> 0xb != 0x1b) {
        uVar12 = uVar13;
      }
    }
    if ((uVar12 != *param_3) && (uVar7 == 0 || uVar12 != uVar7)) {
      if (uVar12 == 0) {
        return 0;
      }
      if (uVar12 == param_4) {
        if (param_3[2] != 0) {
          bVar16 = *param_2;
          if (bVar16 == 0) {
            return 2;
          }
          pbVar9 = local_58 + -1;
          do {
            uVar12 = patternCompare(pbVar9,param_2,param_3,param_4);
            if (uVar12 != 1) {
              return uVar12;
            }
            if (bVar16 < 0xc0) {
              param_2 = param_2 + 1;
              bVar16 = *param_2;
            }
            else {
              do {
                param_2 = param_2 + 1;
                bVar16 = *param_2;
              } while ((char)bVar16 < -0x40);
            }
          } while (bVar16 != 0);
          return 2;
        }
        uVar12 = sqlite3Utf8Read(&local_58);
        if (uVar12 == 0) {
          return 2;
        }
      }
      pbVar9 = local_58;
      if (uVar12 < 0x81) {
        if (bVar16 == 0) {
          local_5b = 0;
        }
        else {
          local_5a = 0;
          local_5b = sqlite3UpperToLower[uVar12];
          uVar12 = (~(uint)(byte)sqlite3CtypeMap[uVar12] | 0xffffffdf) & uVar12;
        }
        local_5c = (char)uVar12;
        do {
          sVar6 = strcspn((char *)param_2,&local_5c);
          if (param_2[sVar6] == 0) {
            return 2;
          }
          param_2 = param_2 + sVar6 + 1;
          uVar12 = patternCompare(pbVar9,param_2,param_3,param_4);
        } while (uVar12 == 1);
        return uVar12;
      }
      goto LAB_01041610;
    }
  } while (uVar12 != uVar7);
  pbVar9 = param_2 + 1;
  bVar2 = *param_2;
  uVar12 = (uint)bVar2;
  param_2 = pbVar9;
  if (0xbf < bVar2) {
    uVar12 = (uint)(byte)sqlite3_db_config_aFlagOp[(ulong)(uint)bVar2 + 0x60];
    bVar2 = *pbVar9;
    while ((char)bVar2 < -0x40) {
      param_2 = param_2 + 1;
      uVar12 = (int)(char)bVar2 & 0x3fU | uVar12 << 6;
      bVar2 = *param_2;
    }
    if (((uVar12 >> 1 == 0x7fff) || (uVar12 < 0x80)) || ((uVar12 & 0xfffff800) == 0xd800))
    goto LAB_01041468;
  }
  if (uVar12 == 0) {
    return 2;
  }
  goto LAB_01041468;
LAB_01041610:
  pbVar15 = param_2 + 1;
  bVar16 = *param_2;
  uVar7 = (uint)bVar16;
  if ((char)bVar16 < '\0') {
    uVar13 = (uint)bVar16;
    if (0xbf < bVar16) {
      uVar7 = (uint)(byte)sqlite3_db_config_aFlagOp[(ulong)uVar13 + 0x60];
      bVar16 = *pbVar15;
      while ((char)bVar16 < -0x40) {
        pbVar15 = pbVar15 + 1;
        uVar7 = (int)(char)bVar16 & 0x3fU | uVar7 << 6;
        bVar16 = *pbVar15;
      }
      uVar13 = 0xfffd;
      if (((uVar7 >> 1 != 0x7fff) && (0x7f < uVar7)) && ((uVar7 & 0xfffff800) != 0xd800))
      goto LAB_01041618;
    }
  }
  else {
LAB_01041618:
    uVar13 = uVar7;
    if (uVar7 == 0) {
      return 2;
    }
  }
  param_2 = pbVar15;
  if ((uVar13 == uVar12) && (uVar7 = patternCompare(pbVar9,pbVar15,param_3,param_4), uVar7 != 1)) {
    return uVar7;
  }
  goto LAB_01041610;
LAB_010412fc:
  param_2 = pbVar15;
  if (bVar4 == bVar10) {
    return 1;
  }
  goto LAB_01040f8c;
}

