
int unixFullPathname(undefined8 param_1,char *param_2,int param_3,char *param_4)

{
  char cVar1;
  code *pcVar2;
  bool bVar3;
  int iVar4;
  uint uVar5;
  size_t sVar6;
  long lVar7;
  char *pcVar8;
  char *pcVar9;
  int *piVar10;
  int iVar11;
  char cVar12;
  uint uVar13;
  undefined8 uVar14;
  int iVar15;
  long lVar16;
  char *pcVar17;
  int iVar18;
  long in_FS_OFFSET;
  undefined1 local_d8 [24];
  uint local_c0;
  long local_40;
  
  iVar18 = 0;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  pcVar8 = (char *)0x0;
  do {
    iVar4 = (*(code *)PTR_lstat64_004db490)(param_2,local_d8);
    pcVar9 = pcVar8;
    if (iVar4 != 0) {
      piVar10 = __errno_location();
      if (*piVar10 == 2) goto LAB_00450ad0;
      sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x9f47,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      iVar18 = *piVar10;
      pcVar9 = strerror(iVar18);
      if (param_2 == (char *)0x0) {
        param_2 = "";
      }
      pcVar17 = "lstat";
      uVar14 = 0x9f47;
LAB_00450a7c:
      sqlite3_log(0xe,"os_unix.c:%d: (%d) %s(%s) - %s",uVar14,iVar18,pcVar17,param_2,pcVar9);
      sqlite3_free(pcVar8);
LAB_00450a99:
      iVar18 = 0xe;
      goto LAB_00450a9e;
    }
    if ((local_c0 & 0xf000) != 0xa000) {
LAB_00450ad0:
      if (param_2 == param_4) {
LAB_00450ad5:
        sqlite3_free(pcVar9);
        iVar18 = (uint)(iVar18 != 0) << 9;
LAB_00450a9e:
        if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
          __stack_chk_fail();
        }
        return iVar18;
      }
      if (param_2 == (char *)0x0) {
                    /* WARNING: Does not return */
        pcVar2 = (code *)invalidInstructionException();
        (*pcVar2)();
      }
      bVar3 = false;
LAB_00450b01:
      sVar6 = strlen(param_2);
      uVar13 = (uint)sVar6 & 0x3fffffff;
      if (*param_2 == '/') {
        iVar4 = 0;
        pcVar8 = param_4;
joined_r0x00450dd8:
        if ((int)uVar13 < param_3) {
          sqlite3_snprintf(param_3 - iVar4,pcVar8,&DAT_004b7643);
          cVar12 = param_4[1];
          if (cVar12 == '\0') {
            lVar7 = 1;
          }
          else {
            lVar16 = 2;
            iVar4 = 1;
            lVar7 = 1;
            while( true ) {
              param_4[lVar16 + -1] = cVar12;
              if (param_4[lVar7] == '/') {
                for (; param_4[lVar7 + 1] == '/'; lVar7 = lVar7 + 1) {
                }
                iVar4 = (int)lVar7;
              }
              iVar4 = iVar4 + 1;
              lVar7 = (long)iVar4;
              cVar12 = param_4[lVar7];
              if (cVar12 == '\0') break;
              lVar16 = lVar16 + 1;
            }
            lVar7 = (long)(int)lVar16;
          }
          param_4[lVar7] = '\0';
          cVar12 = *param_4;
          if (cVar12 == '\0') {
LAB_00450d13:
            *param_4 = '/';
            lVar7 = 1;
          }
          else {
            iVar4 = 0;
            iVar11 = 0;
            lVar7 = 0;
            do {
              if (cVar12 == '/') {
                do {
                  if (param_4[lVar7 + 1] != '.') goto LAB_00450c18;
                  if (param_4[lVar7 + 2] == '/') {
                    iVar11 = iVar11 + 1;
                    goto LAB_00450c26;
                  }
                  if (((param_4[lVar7 + 2] != '.') || (param_4[lVar7 + 3] != '/')) || (iVar4 < 1))
                  goto LAB_00450c18;
                  if (iVar4 + -1 == 0) {
                    iVar4 = 1;
                    goto LAB_00450c1c;
                  }
                  lVar7 = (long)(iVar4 + -1);
                  while (param_4[lVar7 + -1] != '/') {
                    lVar7 = lVar7 + -1;
                    if ((int)lVar7 == 0) goto LAB_00450c1c;
                  }
                  iVar15 = (int)lVar7;
                  if (((param_4[iVar15] == '.') && (iVar4 + -2 == iVar15)) &&
                     (param_4[(long)iVar15 + 1] == '.')) {
                    cVar12 = '/';
                    goto LAB_00450c1c;
                  }
                  iVar11 = iVar11 + 3;
                  iVar4 = iVar15 + -1;
                  lVar7 = (long)iVar11;
                  cVar1 = param_4[lVar7];
                  if (cVar1 == '\0') goto LAB_00450cc0;
                } while (cVar1 == '/');
                cVar12 = cVar1;
LAB_00450c1c:
                param_4[iVar4] = cVar12;
              }
              else {
LAB_00450c18:
                if (-1 < iVar4) goto LAB_00450c1c;
              }
              iVar4 = iVar4 + 1;
LAB_00450c26:
              iVar11 = iVar11 + 1;
              lVar7 = (long)iVar11;
              cVar12 = param_4[lVar7];
            } while (cVar12 != '\0');
LAB_00450cc0:
            if (iVar4 == 0) goto LAB_00450d13;
            lVar7 = (long)iVar4;
          }
          param_4[lVar7] = '\0';
          if (bVar3) goto LAB_00450a03;
          goto LAB_00450ad5;
        }
        *pcVar8 = '\0';
        sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x9ef4,
                    "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      }
      else {
        lVar7 = (*(code *)PTR_getcwd_004db250)(param_4,(long)(param_3 + -2));
        if (lVar7 != 0) {
          if (param_4 == (char *)0x0) {
            pcVar8 = (char *)0x0;
            lVar7 = 1;
            iVar4 = 1;
          }
          else {
            sVar6 = strlen(param_4);
            uVar5 = (uint)sVar6 & 0x3fffffff;
            iVar4 = uVar5 + 1;
            pcVar8 = param_4 + uVar5;
            lVar7 = (long)iVar4;
          }
          uVar13 = uVar13 + iVar4;
          *pcVar8 = '/';
          pcVar8 = param_4 + lVar7;
          goto joined_r0x00450dd8;
        }
        sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x9eeb,
                    "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
        piVar10 = __errno_location();
        iVar18 = *piVar10;
        strerror(iVar18);
        sqlite3_log(0xe,"os_unix.c:%d: (%d) %s(%s) - %s",0x9eeb,iVar18,"getcwd",param_2);
      }
      sqlite3_free(pcVar9);
      goto LAB_00450a99;
    }
    iVar18 = iVar18 + 1;
    if (pcVar8 == (char *)0x0) {
      iVar4 = sqlite3_initialize();
      if (((iVar4 == 0) && (0 < param_3)) &&
         (pcVar9 = (char *)sqlite3Malloc((long)param_3), pcVar9 != (char *)0x0)) goto LAB_004509c0;
      iVar18 = 7;
LAB_00450dbd:
      sqlite3_free(pcVar8);
      goto LAB_00450a9e;
    }
    if (99 < iVar18) {
      sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x9f53,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      sqlite3_free(pcVar8);
      goto LAB_00450a99;
    }
LAB_004509c0:
    iVar4 = (*(code *)PTR_readlink_004db478)(param_2,pcVar9,(long)(param_3 + -1));
    pcVar8 = pcVar9;
    if (iVar4 < 0) {
      sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x9f59,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      piVar10 = __errno_location();
      iVar18 = *piVar10;
      pcVar9 = strerror(iVar18);
      if (param_2 == (char *)0x0) {
        param_2 = "";
      }
      pcVar17 = "readlink";
      uVar14 = 0x9f59;
      goto LAB_00450a7c;
    }
    if (*pcVar9 == '/') {
      pcVar9[iVar4] = '\0';
    }
    else {
      uVar13 = 0;
      iVar11 = iVar4;
      if (param_2 != (char *)0x0) {
        sVar6 = strlen(param_2);
        uVar13 = (uint)sVar6 & 0x3fffffff;
        if ((sVar6 & 0x3fffffff) != 0) {
          lVar7 = (long)(int)uVar13;
          do {
            if (param_2[lVar7 + -1] == '/') {
              uVar13 = (uint)lVar7;
              iVar11 = uVar13 + iVar4;
              break;
            }
            lVar7 = lVar7 + -1;
            uVar13 = 0;
          } while ((int)lVar7 != 0);
        }
      }
      if (param_3 <= iVar11) {
        sqlite3_log(0xe,"%s at line %d of [%.10s]","cannot open file",0x9f5f,
                    "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
        iVar18 = 0xe;
        pcVar9[iVar4] = '\0';
        goto LAB_00450dbd;
      }
      memmove(pcVar9 + (int)uVar13,pcVar9,(long)(iVar4 + 1));
      memcpy(pcVar9,param_2,(long)(int)uVar13);
      pcVar9[iVar11] = '\0';
    }
    if (pcVar9 != param_4) {
      bVar3 = true;
      param_2 = pcVar9;
      goto LAB_00450b01;
    }
LAB_00450a03:
    param_2 = param_4;
    pcVar8 = pcVar9;
  } while( true );
}

