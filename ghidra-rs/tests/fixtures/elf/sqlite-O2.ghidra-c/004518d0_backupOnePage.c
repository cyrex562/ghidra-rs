
ulong backupOnePage(long param_1,uint param_2,long param_3,uint param_4)

{
  long *plVar1;
  long lVar2;
  ulong uVar3;
  uint uVar4;
  uint uVar5;
  long lVar6;
  long lVar7;
  uint uVar8;
  long lVar9;
  long lVar10;
  void *__dest;
  long in_FS_OFFSET;
  bool bVar11;
  long local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  uVar5 = *(uint *)(*(long *)(*(long *)(param_1 + 0x28) + 8) + 0x34);
  plVar1 = *(long **)(*(long *)(param_1 + 8) + 8);
  uVar4 = *(uint *)((long)plVar1 + 0x34);
  lVar2 = *plVar1;
  if (uVar4 == uVar5) {
    bVar11 = true;
    uVar3 = 0;
  }
  else {
    uVar3 = 8;
    if (*(char *)(lVar2 + 0x10) != '\0') goto LAB_004519c7;
    uVar3 = (ulong)(*(char *)(lVar2 + 0x14) != '\0') << 3;
    bVar11 = *(char *)(lVar2 + 0x14) == '\0';
  }
  lVar10 = (long)(int)uVar5;
  lVar9 = (ulong)param_2 * lVar10;
  lVar6 = lVar9 - lVar10;
  if ((lVar6 < lVar9) && (bVar11)) {
    lVar7 = (long)(int)uVar4;
    if ((int)uVar4 <= (int)uVar5) {
      uVar5 = uVar4;
    }
    while( true ) {
      local_48 = 0;
      uVar8 = (uint)(lVar6 / lVar7);
      if (uVar8 != sqlite3PendingByte / uVar4) {
        uVar3 = (**(code **)(lVar2 + 0x108))(lVar2,uVar8 + 1,&local_48,0);
        if (((int)uVar3 != 0) || (uVar3 = sqlite3PagerWrite(), (int)uVar3 != 0)) {
          if (local_48 != 0) {
            sqlite3PagerUnrefNotNull();
            uVar3 = uVar3 & 0xffffffff;
          }
          goto LAB_004519c7;
        }
        __dest = (void *)(lVar6 % lVar7 + *(long *)(local_48 + 8));
        memcpy(__dest,(void *)(param_3 + lVar6 % lVar10),(long)(int)uVar5);
        **(undefined1 **)(local_48 + 0x10) = 0;
        if ((lVar6 == 0) && ((param_4 & 1) == 0)) {
          uVar4 = *(uint *)(*(long *)(*(long *)(param_1 + 0x28) + 8) + 0x40);
          *(uint *)((long)__dest + 0x1c) =
               uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 | uVar4 << 0x18;
        }
        if (local_48 != 0) {
          sqlite3PagerUnrefNotNull();
        }
      }
      lVar6 = lVar6 + lVar7;
      if (lVar9 <= lVar6) break;
      uVar4 = *(uint *)(*(long *)(*(long *)(param_1 + 8) + 8) + 0x34);
    }
    uVar3 = 0;
  }
LAB_004519c7:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar3;
}

