
void roundFunc(long *param_1,int param_2,undefined8 *param_3)

{
  ushort uVar1;
  int iVar2;
  char *__s;
  size_t sVar3;
  double *pdVar4;
  int iVar5;
  long in_FS_OFFSET;
  double dVar6;
  double local_18;
  long local_10;
  
  iVar5 = 0;
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 == 2) {
    if (aType_70[*(ushort *)(param_3[1] + 8) & 0x3f] != '\x05') {
      iVar2 = sqlite3VdbeIntValue();
      iVar5 = 0;
      if (-1 < iVar2) {
        iVar5 = iVar2;
      }
      if (0x1e < iVar5) {
        iVar5 = 0x1e;
      }
      goto LAB_0044dd8b;
    }
  }
  else {
LAB_0044dd8b:
    pdVar4 = (double *)*param_3;
    uVar1 = *(ushort *)(pdVar4 + 1);
    if (aType_70[uVar1 & 0x3f] != '\x05') {
      if ((uVar1 & 8) == 0) {
        if ((uVar1 & 0x24) != 0) {
          dVar6 = (double)(long)*pdVar4;
          goto LAB_0044de44;
        }
        if ((uVar1 & 0x12) != 0) {
          dVar6 = (double)memRealValue_isra_0(*(undefined1 *)((long)pdVar4 + 10),
                                              *(undefined4 *)((long)pdVar4 + 0xc),pdVar4[2]);
          goto LAB_0044de44;
        }
        if (iVar5 != 0) goto LAB_0044ddc7;
        pdVar4 = (double *)*param_1;
        if ((*(byte *)((long)pdVar4 + 9) & 0x24) == 0) {
          *(undefined2 *)(pdVar4 + 1) = 1;
        }
        else {
          vdbeMemClearExternAndSetNull(pdVar4);
        }
        dVar6 = 0.0;
      }
      else {
        dVar6 = *pdVar4;
LAB_0044de44:
        if ((-4503599627370496.0 <= dVar6) && (dVar6 <= 4503599627370496.0)) {
          if (iVar5 == 0) {
            if (0.0 <= dVar6) {
              dVar6 = dVar6 + 0.5;
            }
            else {
              dVar6 = dVar6 - 0.5;
            }
            dVar6 = (double)(long)dVar6;
          }
          else {
LAB_0044ddc7:
            __s = (char *)sqlite3_mprintf(&DAT_004b7af4,iVar5);
            if (__s == (char *)0x0) {
              if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
                sqlite3_result_error_nomem(param_1);
                return;
              }
              goto LAB_0044e034;
            }
            sVar3 = strlen(__s);
            sqlite3AtoF(__s,&local_18,(uint)sVar3 & 0x3fffffff,1);
            sqlite3_free(__s);
            dVar6 = local_18;
          }
        }
        pdVar4 = (double *)*param_1;
        if ((*(byte *)((long)pdVar4 + 9) & 0x24) == 0) {
          *(undefined2 *)(pdVar4 + 1) = 1;
        }
        else {
          vdbeMemClearExternAndSetNull(pdVar4);
        }
        if ((((ulong)dVar6 & 0x7ff0000000000000) == 0x7ff0000000000000) &&
           (((ulong)dVar6 & 0xfffffffffffff) != 0)) goto LAB_0044dea8;
      }
      *pdVar4 = dVar6;
      *(undefined2 *)(pdVar4 + 1) = 8;
    }
  }
LAB_0044dea8:
  if (local_10 == *(long *)(in_FS_OFFSET + 0x28)) {
    return;
  }
LAB_0044e034:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

