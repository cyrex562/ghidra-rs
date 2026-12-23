
ulonglong FUN_140012aa0(byte *param_1,byte *param_2,byte *param_3,uint param_4)

{
  byte *pbVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  size_t sVar5;
  uint uVar6;
  byte bVar7;
  bool bVar8;
  byte bVar9;
  ulonglong uVar10;
  bool bVar11;
  byte *pbVar12;
  bool bVar13;
  byte *local_60;
  char local_53;
  undefined1 local_52;
  undefined1 local_51;
  byte *local_50;
  byte local_41;
  
  bVar7 = param_3[1];
  local_41 = param_3[3];
  local_60 = (byte *)0x0;
LAB_140012af5:
  do {
    bVar9 = *param_1;
    uVar6 = (uint)bVar9;
    local_50 = param_1 + 1;
    if ((char)bVar9 < '\0') {
      uVar2 = uVar6;
      if (bVar9 < 0xc0) goto LAB_140012b80;
      uVar6 = (uint)(byte)"destination database is in use"[(ulonglong)bVar9 + 4];
      bVar9 = *local_50;
      while ((char)bVar9 < -0x40) {
        uVar6 = (uint)(bVar9 & 0x3f) | uVar6 << 6;
        pbVar12 = local_50 + 1;
        local_50 = local_50 + 1;
        bVar9 = *pbVar12;
      }
      uVar2 = 0xfffd;
      if ((((uVar6 & 0xfffffffe) != 0xfffe) && (0x7f < uVar6)) && ((uVar6 & 0xfffff800) != 0xd800))
      goto LAB_140012b07;
    }
    else {
LAB_140012b07:
      uVar2 = uVar6;
      if (uVar6 == 0) {
        return (ulonglong)(*param_2 != 0);
      }
LAB_140012b80:
      if (uVar2 == *param_3) break;
    }
    if (uVar2 == param_4) {
      if (param_3[2] != 0) {
        bVar9 = *param_2;
        uVar6 = (uint)bVar9;
        param_2 = param_2 + 1;
        if (bVar9 < 0xc0) {
LAB_140012c16:
          uVar2 = uVar6;
          if (uVar6 == 0) {
            return 1;
          }
        }
        else {
          uVar6 = (uint)(byte)"destination database is in use"[(ulonglong)(uint)bVar9 + 4];
          bVar9 = *param_2;
          while ((char)bVar9 < -0x40) {
            uVar6 = uVar6 << 6 | (uint)(bVar9 & 0x3f);
            pbVar12 = param_2 + 1;
            param_2 = param_2 + 1;
            bVar9 = *pbVar12;
          }
          uVar2 = 0xfffd;
          if ((((uVar6 & 0xfffffffe) != 0xfffe) && (0x7f < uVar6)) &&
             ((uVar6 & 0xfffff800) != 0xd800)) goto LAB_140012c16;
        }
        param_1 = local_50 + 1;
        bVar9 = *local_50;
        uVar4 = (ulonglong)bVar9;
        if (0xbf < bVar9) {
          uVar4 = (ulonglong)(byte)"destination database is in use"[(ulonglong)(uint)bVar9 + 4];
          bVar9 = *param_1;
          while (uVar6 = (uint)uVar4, (char)bVar9 < -0x40) {
            uVar4 = (ulonglong)((uint)(bVar9 & 0x3f) | uVar6 << 6);
            pbVar12 = param_1 + 1;
            param_1 = param_1 + 1;
            bVar9 = *pbVar12;
          }
          bVar11 = false;
          uVar10 = 0xfffd;
          if (((uVar6 & 0xfffffffe) == 0xfffe) || (uVar6 < 0x80)) {
            bVar13 = false;
            goto LAB_140012e30;
          }
          bVar13 = false;
          if ((uVar6 & 0xfffff800) == 0xd800) goto LAB_140012e30;
        }
        bVar8 = false;
        if ((int)uVar4 == 0x5e) {
          pbVar12 = param_1 + 1;
          bVar9 = *param_1;
          uVar4 = (ulonglong)bVar9;
          bVar11 = true;
          param_1 = pbVar12;
          if (0xbf < bVar9) {
            uVar4 = (ulonglong)(byte)"destination database is in use"[uVar4 + 4];
            bVar9 = *pbVar12;
            while (uVar6 = (uint)uVar4, (char)bVar9 < -0x40) {
              uVar4 = (ulonglong)((uint)(bVar9 & 0x3f) | uVar6 << 6);
              pbVar12 = param_1 + 1;
              param_1 = param_1 + 1;
              bVar9 = *pbVar12;
            }
            bVar13 = false;
            uVar10 = 0xfffd;
            bVar11 = true;
            if (((uVar6 & 0xfffffffe) == 0xfffe) || (uVar6 < 0x80)) goto LAB_140012e30;
            bVar8 = true;
            if ((uVar6 & 0xfffff800) == 0xd800) goto LAB_140012e30;
            goto LAB_140012d70;
          }
          if (bVar9 != 0x5d) goto LAB_140012e1a;
        }
        else {
LAB_140012d70:
          bVar11 = bVar8;
          pbVar12 = param_1;
          if ((int)uVar4 != 0x5d) {
LAB_140012e1a:
            bVar13 = false;
            uVar10 = uVar4;
            goto LAB_140012e30;
          }
        }
        bVar13 = uVar2 == 0x5d;
        param_1 = pbVar12 + 1;
        bVar9 = *pbVar12;
        uVar10 = (ulonglong)bVar9;
        if (0xbf < bVar9) {
          uVar6 = (uint)(byte)"destination database is in use"[(ulonglong)(uint)bVar9 + 4];
          bVar9 = *param_1;
          while ((char)bVar9 < -0x40) {
            uVar6 = (uint)(bVar9 & 0x3f) | uVar6 << 6;
            pbVar12 = param_1 + 1;
            param_1 = param_1 + 1;
            bVar9 = *pbVar12;
          }
          uVar10 = (ulonglong)uVar6;
          if ((uVar6 & 0xfffff800) == 0xd800) {
            uVar10 = 0xfffd;
          }
          if (uVar6 < 0x80) {
            uVar10 = 0xfffd;
          }
          if ((uVar6 & 0xfffffffe) == 0xfffe) {
            uVar10 = 0xfffd;
          }
        }
LAB_140012e30:
        uVar4 = 0;
LAB_140012e73:
        uVar6 = (uint)uVar10;
        if (uVar6 == 0x2d) {
          bVar9 = *param_1;
          uVar3 = (uint)bVar9;
          if (((bVar9 == 0x5d) || ((uint)uVar4 == 0)) || (bVar9 == 0)) goto LAB_140012e9a;
          param_1 = param_1 + 1;
          if (0xbf < bVar9) {
            uVar6 = (uint)(byte)"destination database is in use"[(ulonglong)(uint)bVar9 + 4];
            bVar9 = *param_1;
            while ((char)bVar9 < -0x40) {
              uVar6 = uVar6 << 6 | (uint)(bVar9 & 0x3f);
              pbVar12 = param_1 + 1;
              param_1 = param_1 + 1;
              bVar9 = *pbVar12;
            }
            uVar3 = uVar6;
            if ((uVar6 & 0xfffff800) == 0xd800) {
              uVar3 = 0xfffd;
            }
            if (uVar6 < 0x80) {
              uVar3 = 0xfffd;
            }
            if ((uVar6 & 0xfffffffe) == 0xfffe) {
              uVar3 = 0xfffd;
            }
          }
          bVar8 = true;
          if (uVar3 < uVar2) {
            bVar8 = bVar13;
          }
          if ((uint)uVar4 <= uVar2) {
            bVar13 = bVar8;
          }
          uVar4 = 0;
        }
        else {
          if (uVar6 == 0) {
            return 1;
          }
          if (uVar6 == 0x5d) goto LAB_140012fa0;
LAB_140012e9a:
          uVar4 = uVar10;
          if (uVar2 == uVar6) {
            bVar13 = true;
          }
        }
        bVar9 = *param_1;
        uVar10 = (ulonglong)bVar9;
        param_1 = param_1 + 1;
        if (0xbf < bVar9) {
          uVar6 = (uint)(byte)"destination database is in use"[(ulonglong)(uint)bVar9 + 4];
          bVar9 = *param_1;
          while ((char)bVar9 < -0x40) {
            uVar6 = uVar6 << 6 | (uint)(bVar9 & 0x3f);
            pbVar12 = param_1 + 1;
            param_1 = param_1 + 1;
            bVar9 = *pbVar12;
          }
          uVar3 = uVar6;
          if ((uVar6 & 0xfffff800) == 0xd800) {
            uVar3 = 0xfffd;
          }
          if (uVar6 < 0x80) {
            uVar3 = 0xfffd;
          }
          uVar10 = (ulonglong)uVar3;
          if ((uVar6 & 0xfffffffe) == 0xfffe) {
            uVar10 = 0xfffd;
          }
        }
        goto LAB_140012e73;
      }
      local_60 = local_50 + 1;
      bVar9 = *local_50;
      uVar6 = (uint)bVar9;
      if (0xbf < bVar9) {
        uVar6 = (uint)(byte)"destination database is in use"[(ulonglong)(uint)bVar9 + 4];
        bVar9 = *local_60;
        while ((char)bVar9 < -0x40) {
          uVar6 = (uint)(bVar9 & 0x3f) | uVar6 << 6;
          pbVar12 = local_60 + 1;
          local_60 = local_60 + 1;
          bVar9 = *pbVar12;
        }
        uVar2 = 0xfffd;
        param_1 = local_60;
        if ((((uVar6 & 0xfffffffe) == 0xfffe) || (uVar6 < 0x80)) || ((uVar6 & 0xfffff800) == 0xd800)
           ) goto LAB_14001305d;
      }
      param_1 = local_60;
      uVar2 = uVar6;
      if (uVar6 == 0) {
        return 1;
      }
    }
    else {
      param_1 = local_50;
    }
LAB_14001305d:
    bVar9 = *param_2;
    uVar6 = (uint)bVar9;
    param_2 = param_2 + 1;
    if (0xbf < bVar9) {
      uVar3 = (uint)(byte)"destination database is in use"[(ulonglong)(uint)bVar9 + 4];
      bVar9 = *param_2;
      while ((char)bVar9 < -0x40) {
        uVar3 = uVar3 << 6 | (uint)(bVar9 & 0x3f);
        pbVar12 = param_2 + 1;
        param_2 = param_2 + 1;
        bVar9 = *pbVar12;
      }
      uVar6 = uVar3;
      if ((uVar3 & 0xfffff800) == 0xd800) {
        uVar6 = 0xfffd;
      }
      if (uVar3 < 0x80) {
        uVar6 = 0xfffd;
      }
      if ((uVar3 & 0xfffffffe) == 0xfffe) {
        uVar6 = 0xfffd;
      }
    }
    if ((uVar2 != uVar6) &&
       (((local_41 == 0 || (0x7f < (uVar6 | uVar2))) ||
        ((&DAT_1400fd2b0)[uVar2 & 0xff] != (&DAT_1400fd2b0)[uVar6 & 0xff])))) {
      if (uVar2 != bVar7) {
        return 1;
      }
      if (uVar6 == 0) {
        return 1;
      }
      if (param_1 == local_60) {
        return 1;
      }
    }
  } while( true );
LAB_140013159:
  do {
    bVar9 = *local_50;
    uVar4 = (ulonglong)bVar9;
    local_50 = local_50 + 1;
    if (0xbf < bVar9) {
      uVar4 = (ulonglong)(byte)"destination database is in use"[(ulonglong)(uint)bVar9 + 4];
      bVar9 = *local_50;
      if ((char)bVar9 < -0x40) {
        do {
          uVar4 = (ulonglong)((uint)(bVar9 & 0x3f) | (int)uVar4 << 6);
          bVar9 = local_50[1];
          local_50 = local_50 + 1;
        } while ((char)bVar9 < -0x40);
      }
      uVar6 = (uint)uVar4;
      if ((uVar6 & 0xfffff800) == 0xd800) {
        uVar4 = 0xfffd;
      }
      if (uVar6 < 0x80) {
        uVar4 = 0xfffd;
      }
      if ((uVar6 & 0xfffffffe) == 0xfffe) {
        uVar4 = 0xfffd;
      }
    }
    uVar6 = (uint)uVar4;
    if ((uVar6 != *param_3) && (bVar7 == 0 || uVar6 != bVar7)) {
      if (uVar6 == 0) {
        return 0;
      }
      if (uVar6 == param_4) {
        if (param_3[2] != 0) {
          bVar7 = *param_2;
          if (bVar7 == 0) {
            return 2;
          }
          pbVar12 = local_50 + -1;
          do {
            uVar4 = FUN_140012aa0(pbVar12,param_2,param_3,param_4);
            if ((int)uVar4 != 1) {
              return uVar4;
            }
            if (bVar7 < 0xc0) {
              param_2 = param_2 + 1;
              bVar7 = *param_2;
            }
            else {
              do {
                bVar7 = param_2[1];
                param_2 = param_2 + 1;
              } while ((char)bVar7 < -0x40);
            }
          } while (bVar7 != 0);
          return 2;
        }
        uVar6 = FUN_1400558d0((longlong *)&local_50);
        uVar4 = (ulonglong)uVar6;
        if (uVar6 == 0) {
          return 2;
        }
      }
      pbVar12 = local_50;
      if ((uint)uVar4 < 0x81) {
        if (local_41 == 0) {
          local_52 = 0;
        }
        else {
          local_52 = (&DAT_1400fd2b0)[uVar4];
          local_51 = 0;
          uVar4 = (ulonglong)(byte)((byte)uVar4 & (~(&DAT_1400fd560)[uVar4] | 0xdf));
        }
        local_53 = (char)uVar4;
        do {
          sVar5 = strcspn((char *)param_2,&local_53);
          if (param_2[sVar5] == 0) {
            return 2;
          }
          param_2 = param_2 + sVar5 + 1;
          uVar4 = FUN_140012aa0(pbVar12,param_2,param_3,param_4);
        } while ((int)uVar4 == 1);
        return uVar4;
      }
      goto LAB_140013380;
    }
  } while (uVar6 != bVar7);
  bVar9 = *param_2;
  uVar6 = (uint)bVar9;
  param_2 = param_2 + 1;
  if (0xbf < bVar9) {
    uVar6 = (uint)(byte)"destination database is in use"[(ulonglong)(uint)bVar9 + 4];
    bVar9 = *param_2;
    while ((char)bVar9 < -0x40) {
      uVar6 = uVar6 << 6 | (uint)(bVar9 & 0x3f);
      pbVar12 = param_2 + 1;
      param_2 = param_2 + 1;
      bVar9 = *pbVar12;
    }
    if ((((uVar6 & 0xfffffffe) == 0xfffe) || (uVar6 < 0x80)) || ((uVar6 & 0xfffff800) == 0xd800))
    goto LAB_140013159;
  }
  if (uVar6 == 0) {
    return 2;
  }
  goto LAB_140013159;
LAB_140013380:
  bVar7 = *param_2;
  uVar6 = (uint)bVar7;
  param_2 = param_2 + 1;
  if ((char)bVar7 < '\0') {
    if (bVar7 < 0xc0) {
      uVar2 = uVar6;
    }
    else {
      uVar6 = (uint)(byte)"destination database is in use"[(ulonglong)bVar7 + 4];
      bVar7 = *param_2;
      while ((char)bVar7 < -0x40) {
        uVar6 = uVar6 << 6 | (uint)(bVar7 & 0x3f);
        pbVar1 = param_2 + 1;
        param_2 = param_2 + 1;
        bVar7 = *pbVar1;
      }
      uVar2 = 0xfffd;
      if ((((uVar6 & 0xfffffffe) != 0xfffe) && (0x7f < uVar6)) && ((uVar6 & 0xfffff800) != 0xd800))
      goto LAB_14001338b;
    }
  }
  else {
LAB_14001338b:
    uVar2 = uVar6;
    if (uVar6 == 0) {
      return 2;
    }
  }
  if ((uVar2 == (uint)uVar4) &&
     (uVar10 = FUN_140012aa0(pbVar12,param_2,param_3,param_4), (int)uVar10 != 1)) {
    return uVar10;
  }
  goto LAB_140013380;
LAB_140012fa0:
  if (bVar13 == bVar11) {
    return 1;
  }
  goto LAB_140012af5;
}

