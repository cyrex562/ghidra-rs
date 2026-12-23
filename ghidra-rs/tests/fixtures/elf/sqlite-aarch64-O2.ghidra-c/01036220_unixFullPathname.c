
undefined4 unixFullPathname(undefined8 param_1,c_char *param_2,int param_3,c_char *param_4)

{
  undefined4 uVar1;
  c_char cVar2;
  bool bVar3;
  byte bVar4;
  int iVar5;
  int iVar6;
  int *piVar7;
  usize uVar8;
  long lVar9;
  usize uVar10;
  char *pcVar11;
  undefined8 uVar12;
  char *pcVar13;
  int iVar14;
  ulong uVar15;
  uint uVar16;
  uint uVar17;
  int iVar18;
  ulong uVar19;
  ulong uVar20;
  ulong uVar21;
  c_char *pcVar22;
  ____u8 src;
  undefined4 uVar23;
  undefined1 auStack_e0 [16];
  uint local_d0;
  
  iVar6 = 0;
  src = (____u8)0x0;
LAB_01036290:
  iVar5 = (*(code *)PTR_lstat64_011189a0)(param_2,auStack_e0);
  if (iVar5 != 0) {
    piVar7 = __errno_location();
    if (*piVar7 != 2) {
      sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x9f47,&DAT_01004379);
      iVar5 = *piVar7;
      pcVar11 = strerror(iVar5);
      pcVar22 = (c_char *)0x100607c;
      if (param_2 != (c_char *)0x0) {
        pcVar22 = param_2;
      }
      pcVar13 = "lstat";
      uVar12 = 0x9f47;
LAB_010366b8:
      uVar23 = 0xe;
      sqlite3_log(0xe,"os_unix.c:%d: (%d) %s(%s) - %s",uVar12,iVar5,pcVar13,pcVar22,pcVar11);
      iVar5 = iVar6;
      goto LAB_010366bc;
    }
LAB_010362dc:
    bVar3 = true;
    pcVar22 = param_2;
joined_r0x010362e4:
    iVar5 = iVar6;
    if (pcVar22 != param_4) {
      if (pcVar22 == (c_char *)0x0) {
        uVar17 = 0;
      }
      else {
        uVar8 = strlen(pcVar22);
        uVar17 = (uint)uVar8 & 0x3fffffff;
      }
      if (*pcVar22 == 0x2f) {
        uVar15 = 0;
      }
      else {
        lVar9 = (*(code *)PTR_getcwd_01118760)(param_4,(long)(param_3 + -2));
        if (lVar9 == 0) {
          sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x9eeb,&DAT_01004379);
          piVar7 = __errno_location();
          iVar5 = *piVar7;
          pcVar11 = strerror(iVar5);
          pcVar13 = "getcwd";
          uVar12 = 0x9eeb;
          goto LAB_010366b8;
        }
        if (param_4 == (c_char *)0x0) {
          uVar16 = 0;
        }
        else {
          uVar8 = strlen(param_4);
          uVar16 = (uint)uVar8 & 0x3fffffff;
        }
        uVar15 = (ulong)(uVar16 + 1);
        param_4[uVar16] = 0x2f;
      }
      if ((int)((int)uVar15 + uVar17) < param_3) {
        sqlite3_snprintf(param_3 - (int)uVar15,param_4 + uVar15,"%s",pcVar22);
        cVar2 = param_4[1];
        if (cVar2 == 0) {
          uVar15 = 1;
        }
        else {
          uVar15 = 1;
          uVar19 = 1;
          do {
            uVar17 = (uint)uVar19;
            param_4[uVar15] = cVar2;
            if ((param_4[(int)uVar17] == 0x2f) && (param_4[(long)(int)uVar17 + 1] == 0x2f)) {
              pcVar22 = param_4 + (long)(int)uVar17 + 2;
              do {
                cVar2 = *pcVar22;
                uVar17 = (int)uVar19 + 1;
                uVar19 = (ulong)uVar17;
                pcVar22 = pcVar22 + 1;
              } while (cVar2 == 0x2f);
            }
            uVar15 = uVar15 + 1;
            uVar19 = (long)(int)uVar17 + 1;
            cVar2 = param_4[uVar19];
          } while (cVar2 != 0);
          uVar15 = uVar15 & 0xffffffff;
        }
        uVar19 = 0;
        uVar20 = 0;
        param_4[uVar15] = 0;
        do {
          iVar18 = (int)uVar20;
          pcVar22 = param_4 + iVar18;
          cVar2 = *pcVar22;
          iVar14 = (int)uVar19;
          if (cVar2 == 0x2f) {
            uVar15 = (long)iVar18 + 1;
            if (param_4[uVar15] != 0x2e) goto LAB_010364c4;
            if (pcVar22[2] != 0x2f) {
              if (((pcVar22[2] == 0x2e) && (pcVar22[3] == 0x2f)) &&
                 (uVar21 = (ulong)(iVar14 - 1), 0 < iVar14)) {
                uVar15 = (ulong)(iVar18 + 2);
                pcVar22 = param_4 + uVar21 + 1;
                iVar18 = -2;
                do {
                  uVar17 = (int)uVar21 + 1;
                  if (uVar17 < 2) goto LAB_010364c4;
                  iVar18 = iVar18 + 1;
                  uVar21 = (ulong)((int)uVar21 - 1);
                  pcVar22 = pcVar22 + -1;
                } while ((param_4 + uVar17)[-2] != 0x2f);
                if (((*pcVar22 != 0x2e) || (iVar18 != 0)) || (param_4[uVar17] != 0x2e))
                goto LAB_01036410;
              }
              goto LAB_010364c4;
            }
            uVar21 = uVar19;
          }
          else {
            if (cVar2 == 0) goto LAB_01036280;
LAB_010364c4:
            if (-1 < iVar14) {
              param_4[uVar19] = cVar2;
            }
            uVar15 = uVar20;
            uVar21 = (ulong)(iVar14 + 1);
          }
LAB_01036410:
          uVar19 = uVar21;
          uVar20 = (ulong)((int)uVar15 + 1);
        } while( true );
      }
      param_4[uVar15] = 0;
      uVar23 = 0xe;
      sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x9ef4,&DAT_01004379);
      goto LAB_010366bc;
    }
    goto LAB_01036288;
  }
  if ((local_d0 & 0xf000) != 0xa000) goto LAB_010362dc;
  iVar5 = iVar6 + 1;
  if (src == (____u8)0x0) {
    iVar6 = sqlite3_initialize();
    uVar23 = 7;
    if ((param_3 < 1) || (iVar6 != 0)) {
      src = (____u8)0x0;
    }
    else {
      src = (____u8)sqlite3Malloc(param_3);
      if (src != (____u8)0x0) goto LAB_010364f4;
    }
  }
  else if (iVar6 < 99) {
LAB_010364f4:
    uVar15 = (*(code *)PTR_readlink_01118988)(param_2,src,(long)(param_3 + -1));
    iVar6 = (int)uVar15;
    if (-1 < iVar6) {
      if (*src != 0x2f) {
        if (param_2 == (c_char *)0x0) {
          uVar8 = 0;
        }
        else {
          uVar10 = strlen(param_2);
          uVar8 = (usize)((uint)uVar10 & 0x3fffffff);
          if ((uVar10 & 0x3fffffff) != 0) {
            do {
              if (param_2[uVar8 - 1] == 0x2f) break;
              uVar17 = (int)uVar8 - 1;
              uVar8 = (usize)uVar17;
            } while (uVar17 != 0);
          }
        }
        uVar17 = (int)uVar8 + iVar6;
        if (param_3 <= (int)uVar17) {
          uVar23 = 0xe;
          sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x9f5f,&DAT_01004379);
          src[uVar15 & 0x7fffffff] = 0;
          goto LAB_010366bc;
        }
        memmoveFast(src + uVar8,src,(ulong)(iVar6 + 1));
        memcpyFast(src,param_2,uVar8);
        uVar15 = (ulong)uVar17;
      }
      bVar3 = false;
      src[uVar15 & 0xffffffff] = 0;
      pcVar22 = src;
      iVar6 = iVar5;
      goto joined_r0x010362e4;
    }
    uVar23 = 0xe;
    sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x9f59,&DAT_01004379);
    piVar7 = __errno_location();
    iVar6 = *piVar7;
    pcVar11 = strerror(iVar6);
    pcVar22 = (c_char *)0x100607c;
    if (param_2 != (c_char *)0x0) {
      pcVar22 = param_2;
    }
    sqlite3_log(0xe,"os_unix.c:%d: (%d) %s(%s) - %s",0x9f59,iVar6,"readlink",pcVar22,pcVar11);
  }
  else {
    uVar23 = 0xe;
    sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x9f53,&DAT_01004379);
  }
LAB_010366bc:
  bVar4 = 0;
  goto joined_r0x010365b8;
LAB_01036280:
  if (iVar14 == 0) {
    *param_4 = 0x2f;
    iVar14 = 1;
  }
  param_4[iVar14] = 0;
LAB_01036288:
  param_2 = param_4;
  if (bVar3) {
    uVar23 = 0;
    bVar4 = 1;
joined_r0x010365b8:
    if (src != (____u8)0x0) {
      if (sqlite3Config != 0) {
        iVar6 = (*DAT_01118580)(src);
        sqlite3Stat = sqlite3Stat - iVar6;
        DAT_0111a540 = DAT_0111a540 + -1;
      }
      (*DAT_01118570)(src);
    }
    uVar1 = 0x200;
    if (!(bool)(bVar4 & iVar5 != 0)) {
      uVar1 = uVar23;
    }
    return uVar1;
  }
  goto LAB_01036290;
}

