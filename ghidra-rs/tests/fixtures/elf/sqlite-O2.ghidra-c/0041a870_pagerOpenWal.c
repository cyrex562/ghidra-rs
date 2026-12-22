
int pagerOpenWal(long *param_1)

{
  long lVar1;
  long lVar2;
  long lVar3;
  long *plVar4;
  int iVar5;
  long *__s;
  ulong uVar6;
  size_t __n;
  char cVar7;
  long in_FS_OFFSET;
  uint local_44;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  cVar7 = '\0';
  if ((char)param_1[1] != '\0') {
    iVar5 = pagerLockDb(param_1,4);
    if (iVar5 != 0) {
      lVar1 = *(long *)param_1[9];
      if (lVar1 != 0) {
        if (*(char *)((long)param_1 + 0x11) == '\0') {
          (**(code **)(lVar1 + 0x40))((long *)param_1[9],1);
        }
        if (*(char *)((long)param_1 + 0x16) != '\x05') {
          *(undefined1 *)((long)param_1 + 0x16) = 1;
        }
      }
      *(char *)((long)param_1 + 0x17) = (char)param_1[2];
      goto LAB_0041a9ad;
    }
    cVar7 = (char)param_1[1];
  }
  lVar1 = *param_1;
  lVar2 = param_1[0x19];
  param_1[0x24] = 0;
  iVar5 = 7;
  lVar3 = param_1[0x25];
  plVar4 = (long *)param_1[9];
  __n = (long)*(int *)(lVar1 + 4) + 0x90;
  __s = (long *)sqlite3Malloc(__n);
  if (__s != (long *)0x0) {
    memset(__s,0,__n);
    *__s = lVar1;
    *(undefined2 *)((long)__s + 0x3c) = 0xffff;
    *(undefined2 *)((long)__s + 0x44) = 0x101;
    __s[4] = lVar2;
    __s[2] = (long)(__s + 0x12);
    __s[1] = (long)plVar4;
    __s[0x10] = lVar3;
    *(char *)((long)__s + 0x3f) = (cVar7 != '\0') * '\x02';
    local_44 = 0x80006;
    iVar5 = (**(code **)(lVar1 + 0x28))(lVar1,lVar3,__s + 0x12,0x80006,&local_44);
    if (iVar5 == 0) {
      if ((local_44 & 1) != 0) {
        *(undefined1 *)((long)__s + 0x42) = 1;
      }
      if (*plVar4 != 0) {
        uVar6 = (**(code **)(*plVar4 + 0x60))(plVar4);
        if ((uVar6 & 0x400) != 0) {
          *(undefined1 *)((long)__s + 0x44) = 0;
        }
        if ((uVar6 & 0x1000) != 0) {
          *(undefined1 *)((long)__s + 0x45) = 0;
        }
      }
      param_1[0x24] = (long)__s;
    }
    else {
      walIndexClose(__s,0);
      plVar4 = (long *)__s[2];
      if (*plVar4 != 0) {
        (**(code **)(*plVar4 + 8))(plVar4);
        *plVar4 = 0;
      }
      sqlite3_free(__s);
    }
  }
LAB_0041a9ad:
  pagerFixMaplimit(param_1);
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return iVar5;
}

