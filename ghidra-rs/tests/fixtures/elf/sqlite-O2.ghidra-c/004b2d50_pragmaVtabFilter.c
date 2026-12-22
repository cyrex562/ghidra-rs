
int pragmaVtabFilter(long *param_1,undefined8 param_2,undefined8 param_3,int param_4,long *param_5)

{
  long *plVar1;
  long lVar2;
  char *__s;
  int iVar3;
  long lVar4;
  size_t sVar5;
  undefined8 uVar6;
  uint uVar7;
  long *plVar8;
  long in_FS_OFFSET;
  undefined1 local_58 [16];
  undefined4 local_48;
  int local_44;
  uint local_40;
  ushort local_3c;
  long local_30;
  
  lVar2 = *param_1;
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  sqlite3_finalize(param_1[1]);
  param_1[1] = 0;
  sqlite3_free(param_1[3]);
  param_1[3] = 0;
  sqlite3_free(param_1[4]);
  param_1[4] = 0;
  if (0 < param_4) {
    plVar1 = param_5 + param_4;
    plVar8 = param_1 + ((ulong)(*(byte *)(*(long *)(lVar2 + 0x20) + 9) >> 5 & 1) ^ 1) + 3;
    do {
      lVar4 = *param_5;
      if (lVar4 != 0) {
        if (((~*(ushort *)(lVar4 + 8) & 0x202) == 0) && (*(char *)(lVar4 + 10) == '\x01')) {
          lVar4 = *(long *)(lVar4 + 0x10);
        }
        else {
          if ((*(ushort *)(lVar4 + 8) & 1) != 0) goto LAB_004b2e09;
          lVar4 = valueToText(lVar4,1);
        }
        if (lVar4 != 0) {
          lVar4 = sqlite3_mprintf(&DAT_004b7643);
          *plVar8 = lVar4;
          if (lVar4 == 0) goto LAB_004b2f58;
        }
      }
LAB_004b2e09:
      param_5 = param_5 + 1;
      plVar8 = plVar8 + 1;
    } while (param_5 != plVar1);
  }
  local_3c = 0;
  local_44 = *(int *)(*(long *)(lVar2 + 0x18) + 0x8c);
  local_48 = 0;
  local_40 = 0;
  local_58 = (undefined1  [16])0x0;
  enlargeAndAppend(local_58,"PRAGMA ",7);
  if (param_1[4] != 0) {
    sqlite3_str_appendf(local_58,&DAT_004b8746);
  }
  __s = (char *)**(undefined8 **)(lVar2 + 0x20);
  if (__s == (char *)0x0) {
    uVar7 = 0;
  }
  else {
    sVar5 = strlen(__s);
    uVar7 = (uint)sVar5 & 0x3fffffff;
  }
  sqlite3_str_append(local_58,__s,uVar7);
  if (param_1[3] != 0) {
    sqlite3_str_appendf(local_58,"=%Q");
  }
  if (local_58._8_8_ != 0) {
    *(undefined1 *)(local_58._8_8_ + (ulong)local_40) = 0;
    if ((local_44 == 0) || ((local_3c & 0x400) != 0)) {
      lVar4 = local_58._8_8_;
    }
    else {
      lVar4 = strAccumFinishRealloc(local_58);
    }
    if (lVar4 != 0) {
      iVar3 = sqlite3LockAndPrepare
                        (*(undefined8 *)(lVar2 + 0x18),lVar4,0xffffffff,0x80,0,param_1 + 1,0);
      sqlite3_free(lVar4);
      if (iVar3 == 0) {
        iVar3 = pragmaVtabNext(param_1);
      }
      else {
        uVar6 = sqlite3_errmsg(*(undefined8 *)(lVar2 + 0x18));
        uVar6 = sqlite3_mprintf(&DAT_004b7643,uVar6);
        *(undefined8 *)(lVar2 + 0x10) = uVar6;
      }
      goto LAB_004b2f5d;
    }
  }
LAB_004b2f58:
  iVar3 = 7;
LAB_004b2f5d:
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar3;
}

