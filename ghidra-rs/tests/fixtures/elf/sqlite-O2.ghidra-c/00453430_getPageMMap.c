
ulong getPageMMap(long param_1,uint param_2,long *param_3,uint param_4)

{
  long lVar1;
  uint uVar2;
  ulong uVar3;
  void *__s;
  size_t __n;
  long in_FS_OFFSET;
  int local_3c;
  long local_38;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  local_3c = 0;
  if (param_2 < 2) {
    if (param_2 != 0) goto LAB_004534a0;
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0xe38e,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    uVar3 = 0xb;
  }
  else {
    if ((*(char *)(param_1 + 0x15) != '\x01') && ((param_4 & 2) == 0)) {
LAB_004534a0:
      if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
        uVar3 = getPageNormal(param_1,param_2,param_3,param_4);
        return uVar3;
      }
      goto LAB_004536af;
    }
    if (*(long *)(param_1 + 0x120) != 0) {
      uVar2 = sqlite3WalFindFrame_constprop_0(*(long *)(param_1 + 0x120),param_2,&local_3c);
      uVar3 = (ulong)uVar2;
      if (uVar2 != 0) {
        *param_3 = 0;
        goto LAB_004535c7;
      }
      if (local_3c != 0) goto LAB_004534a0;
    }
    local_38 = 0;
    uVar2 = (**(code **)(**(long **)(param_1 + 0x48) + 0x88))();
    uVar3 = (ulong)uVar2;
    if (uVar2 == 0) {
      if (local_38 == 0) goto LAB_004534a0;
      if ((*(byte *)(param_1 + 0x15) < 2) && (*(char *)(param_1 + 0x10) == '\0')) {
LAB_00453521:
        lVar1 = local_38;
        __s = *(void **)(param_1 + 0xa8);
        if (__s == (void *)0x0) {
          __n = (ulong)*(ushort *)(param_1 + 0xb0) + 0x48;
          __s = (void *)sqlite3Malloc(__n);
          if (__s == (void *)0x0) {
            (**(code **)(**(long **)(param_1 + 0x48) + 0x90))
                      (*(long **)(param_1 + 0x48),(ulong)(param_2 - 1) * *(long *)(param_1 + 0xc0),
                       lVar1);
            uVar3 = 7;
            goto LAB_004535c0;
          }
          memset(__s,0,__n);
          *(long *)((long)__s + 0x28) = param_1;
          *(long *)((long)__s + 0x10) = (long)__s + 0x48;
          *(undefined4 *)((long)__s + 0x34) = 0x10020;
        }
        else {
          *(undefined8 *)(param_1 + 0xa8) = *(undefined8 *)((long)__s + 0x20);
          *(undefined8 *)((long)__s + 0x20) = 0;
          **(undefined8 **)((long)__s + 0x10) = 0;
        }
        *(uint *)((long)__s + 0x30) = param_2;
        *(long *)((long)__s + 8) = lVar1;
        *(int *)(param_1 + 0x98) = *(int *)(param_1 + 0x98) + 1;
      }
      else {
        __s = (void *)sqlite3PagerLookup(param_1);
        uVar3 = 0;
        if (__s == (void *)0x0) goto LAB_00453521;
        (**(code **)(**(long **)(param_1 + 0x48) + 0x90))
                  (*(long **)(param_1 + 0x48),(ulong)(param_2 - 1) * *(long *)(param_1 + 0xc0),
                   local_38);
        uVar3 = 0;
      }
    }
    else {
LAB_004535c0:
      __s = (void *)0x0;
    }
    *param_3 = (long)__s;
  }
LAB_004535c7:
  if (local_30 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar3;
  }
LAB_004536af:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

