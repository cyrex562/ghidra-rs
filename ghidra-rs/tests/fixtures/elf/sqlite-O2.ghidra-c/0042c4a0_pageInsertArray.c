
undefined8
pageInsertArray(long param_1,long param_2,undefined8 *param_3,long param_4,int param_5,int param_6,
               long param_7)

{
  ushort uVar1;
  long lVar2;
  void *__src;
  long lVar3;
  void *pvVar4;
  undefined8 uVar5;
  long lVar6;
  void *pvVar7;
  long in_FS_OFFSET;
  void *local_88;
  int local_7c;
  undefined1 local_44 [4];
  long local_40;
  
  param_6 = param_6 + param_5;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_5 < param_6) {
    lVar2 = *(long *)(param_1 + 0x50);
    pvVar7 = (void *)*param_3;
    if (param_5 < *(int *)(param_7 + 0x50)) {
      local_7c = 0;
    }
    else {
      lVar3 = 1;
      do {
        if (param_5 < *(int *)(param_7 + 0x50 + lVar3 * 4)) {
          local_7c = (int)lVar3;
          goto LAB_0042c508;
        }
        lVar3 = lVar3 + 1;
      } while (lVar3 != 7);
      local_7c = 6;
    }
LAB_0042c508:
    lVar6 = (long)local_7c;
    local_88 = *(void **)(param_7 + 0x20 + lVar6 * 8);
    lVar3 = (long)param_5 * 2;
    param_4 = param_4 + (long)param_5 * -2;
    do {
      uVar1 = *(ushort *)(*(long *)(param_7 + 0x18) + lVar3);
      if ((*(char *)(lVar2 + 1) == '\0') && (*(char *)(lVar2 + 2) == '\0')) {
LAB_0042c558:
        if ((long)(ulong)uVar1 <= (long)pvVar7 - param_2) {
          pvVar4 = (void *)((long)pvVar7 - (ulong)uVar1);
          pvVar7 = pvVar4;
          goto LAB_0042c573;
        }
LAB_0042c656:
        uVar5 = 1;
        goto LAB_0042c65b;
      }
      pvVar4 = (void *)pageFindSlot(param_1,uVar1,local_44);
      if (pvVar4 == (void *)0x0) goto LAB_0042c558;
LAB_0042c573:
      __src = *(void **)(*(long *)(param_7 + 0x10) + lVar3 * 4);
      if ((local_88 < (void *)((long)__src + (ulong)uVar1)) && (__src < local_88)) {
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11c5a,
                    "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
        goto LAB_0042c656;
      }
      param_5 = param_5 + 1;
      pvVar4 = memmove(pvVar4,__src,(ulong)uVar1);
      *(char *)(param_4 + lVar3) = (char)((ulong)((long)pvVar4 - lVar2) >> 8);
      *(char *)(param_4 + 1 + lVar3) = (char)((long)pvVar4 - lVar2);
      if (param_6 == param_5) goto LAB_0042c680;
      if (*(int *)(param_7 + 0x50 + lVar6 * 4) <= param_5) {
        local_7c = local_7c + 1;
        lVar6 = (long)local_7c;
        local_88 = *(void **)(param_7 + 0x20 + lVar6 * 8);
      }
      lVar3 = lVar3 + 2;
    } while( true );
  }
LAB_0042c688:
  uVar5 = 0;
LAB_0042c65b:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar5;
LAB_0042c680:
  *param_3 = pvVar7;
  goto LAB_0042c688;
}

