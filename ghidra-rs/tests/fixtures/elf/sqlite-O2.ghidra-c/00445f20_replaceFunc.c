
void replaceFunc(long *param_1,undefined8 param_2,long *param_3)

{
  uint uVar1;
  char cVar2;
  long lVar3;
  uint uVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  void *__src;
  char *__s2;
  void *__dest;
  long lVar9;
  void *pvVar10;
  int iVar11;
  int iVar12;
  int iVar13;
  long local_80;
  int local_68;
  uint local_64;
  void *local_58;
  
  lVar9 = *param_3;
  if (lVar9 != 0) {
    lVar3 = *(long *)(*param_1 + 0x28);
    if (((~*(ushort *)(lVar9 + 8) & 0x202) == 0) && (*(char *)(lVar9 + 10) == '\x01')) {
      __src = *(void **)(lVar9 + 0x10);
    }
    else {
      if ((*(ushort *)(lVar9 + 8) & 1) != 0) {
        return;
      }
      __src = (void *)valueToText(lVar9,1);
    }
    if (__src != (void *)0x0) {
      iVar5 = sqlite3ValueBytes(*param_3,1);
      lVar9 = param_3[1];
      if (lVar9 != 0) {
        if (((~*(ushort *)(lVar9 + 8) & 0x202) == 0) && (*(char *)(lVar9 + 10) == '\x01')) {
          __s2 = *(char **)(lVar9 + 0x10);
        }
        else {
          if ((*(ushort *)(lVar9 + 8) & 1) != 0) {
            return;
          }
          __s2 = (char *)valueToText(lVar9,1);
        }
        if (__s2 != (char *)0x0) {
          if (*__s2 == '\0') {
            sqlite3VdbeMemCopy(*param_1,*param_3);
            return;
          }
          iVar6 = sqlite3ValueBytes(param_3[1],1);
          lVar9 = param_3[2];
          if (lVar9 != 0) {
            if (((~*(ushort *)(lVar9 + 8) & 0x202) == 0) && (*(char *)(lVar9 + 10) == '\x01')) {
              local_58 = *(void **)(lVar9 + 0x10);
            }
            else {
              if ((*(ushort *)(lVar9 + 8) & 1) != 0) {
                return;
              }
              local_58 = (void *)valueToText(lVar9,1);
            }
            if (local_58 != (void *)0x0) {
              iVar7 = sqlite3ValueBytes(param_3[2],1);
              local_80 = (long)(iVar5 + 1);
              __dest = (void *)contextMalloc(param_1,local_80);
              if (__dest != (void *)0x0) {
                iVar12 = iVar5 - iVar6;
                if (iVar12 < 0) {
                  pvVar10 = __dest;
                  local_68 = iVar5;
                }
                else {
                  iVar13 = 0;
                  iVar11 = 0;
                  local_64 = 0;
                  do {
                    while( true ) {
                      cVar2 = *(char *)((long)iVar11 + (long)__src);
                      if ((cVar2 == *__s2) &&
                         (iVar8 = memcmp((char *)((long)iVar11 + (long)__src),__s2,(long)iVar6),
                         iVar8 == 0)) break;
                      lVar9 = (long)iVar13;
                      iVar11 = iVar11 + 1;
                      iVar13 = iVar13 + 1;
                      *(char *)((long)__dest + lVar9) = cVar2;
                      pvVar10 = __dest;
                      if (iVar12 < iVar11) goto LAB_00446180;
                    }
                    if (iVar6 < iVar7) {
                      local_80 = local_80 + (iVar7 - iVar6);
                      if ((long)*(int *)(lVar3 + 0x88) < local_80 + -1) {
                        *(undefined4 *)((long)param_1 + 0x24) = 0x12;
                        sqlite3VdbeMemSetStr
                                  (*param_1,"string or blob too big",0xffffffffffffffff,1,0);
LAB_004462d9:
                        sqlite3_free(__dest);
                        return;
                      }
                      uVar1 = local_64 + 1;
                      uVar4 = local_64 & uVar1;
                      local_64 = uVar1;
                      if (uVar4 == 0) {
                        pvVar10 = (void *)sqlite3Realloc(__dest,(local_80 - iVar5) + -1 +
                                                                (long)(int)local_80);
                        if (pvVar10 == (void *)0x0) {
                          sqlite3_result_error_nomem(param_1);
                          goto LAB_004462d9;
                        }
                        __dest = pvVar10;
                      }
                    }
                    memcpy((void *)((long)iVar13 + (long)__dest),local_58,(long)iVar7);
                    iVar13 = iVar13 + iVar7;
                    iVar11 = iVar11 + iVar6;
                    pvVar10 = __dest;
                  } while (iVar11 <= iVar12);
LAB_00446180:
                  local_68 = iVar5 - iVar11;
                  __src = (void *)((long)__src + (long)iVar11);
                  __dest = (void *)((long)iVar13 + (long)pvVar10);
                  iVar5 = iVar13 + local_68;
                }
                memcpy(__dest,__src,(long)local_68);
                *(undefined1 *)((long)pvVar10 + (long)iVar5) = 0;
                setResultStrOrError(param_1,pvVar10,iVar5,1,sqlite3_free);
                return;
              }
            }
          }
        }
      }
    }
  }
  return;
}

