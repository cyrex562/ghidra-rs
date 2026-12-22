
undefined8 syncJournal_part_0(long param_1,int param_2)

{
  uint uVar1;
  uint uVar2;
  undefined8 uVar3;
  long lVar4;
  char cVar5;
  long *plVar6;
  long in_FS_OFFSET;
  long local_24 [2];
  uint local_14;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  if (*(char *)(param_1 + 0xb) == '\0') {
    plVar6 = *(long **)(param_1 + 0x50);
    if ((*plVar6 == 0) || (*(char *)(param_1 + 9) == '\x04')) {
      *(undefined8 *)(param_1 + 0x68) = *(undefined8 *)(param_1 + 0x60);
    }
    else {
      lVar4 = **(long **)(param_1 + 0x48);
      if (lVar4 == 0) {
        uVar2 = 0;
LAB_004511cb:
        local_24[1] = 0xd763a120f905d5d9;
        uVar1 = *(uint *)(param_1 + 0x34);
        local_14 = uVar1 >> 0x18 | (uVar1 & 0xff0000) >> 8 | (uVar1 & 0xff00) << 8 | uVar1 << 0x18;
        lVar4 = 0;
        if (*(long *)(param_1 + 0x60) != 0) {
          lVar4 = ((*(long *)(param_1 + 0x60) + -1) / (long)(ulong)*(uint *)(param_1 + 0xb8) + 1) *
                  (ulong)*(uint *)(param_1 + 0xb8);
        }
        uVar3 = (**(code **)(*plVar6 + 0x10))(plVar6,local_24,8);
        if ((((int)uVar3 != 0) ||
            ((local_24[0] == -0x289c5edf06fa2a27 &&
             (uVar3 = (**(code **)(**(long **)(param_1 + 0x50) + 0x18))
                                (*(long **)(param_1 + 0x50),&zerobyte_73,1,lVar4), (int)uVar3 != 0))
            )) && ((int)uVar3 != 0x20a)) goto LAB_0045138d;
        plVar6 = *(long **)(param_1 + 0x50);
        if (((*(char *)(param_1 + 0xc) != '\0') && ((uVar2 & 0x400) == 0)) &&
           (*(char *)(param_1 + 0xe) != '\0')) {
          uVar3 = (**(code **)(*plVar6 + 0x28))();
          if ((int)uVar3 != 0) goto LAB_0045138d;
          plVar6 = *(long **)(param_1 + 0x50);
        }
        uVar3 = (**(code **)(*plVar6 + 0x18))
                          (plVar6,local_24 + 1,0xc,*(undefined8 *)(param_1 + 0x68));
        if ((int)uVar3 != 0) goto LAB_0045138d;
      }
      else {
        uVar2 = (**(code **)(lVar4 + 0x60))(*(long **)(param_1 + 0x48));
        if ((uVar2 & 0x200) == 0) {
          plVar6 = *(long **)(param_1 + 0x50);
          goto LAB_004511cb;
        }
      }
      if ((uVar2 & 0x400) == 0) {
        cVar5 = *(char *)(param_1 + 0xe);
        if (cVar5 == '\x03') {
          cVar5 = '\x13';
        }
        else if (cVar5 == '\0') goto LAB_00451340;
        uVar3 = (**(code **)(**(long **)(param_1 + 0x50) + 0x28))(*(long **)(param_1 + 0x50),cVar5);
        if ((int)uVar3 != 0) goto LAB_0045138d;
      }
LAB_00451340:
      *(undefined8 *)(param_1 + 0x68) = *(undefined8 *)(param_1 + 0x60);
      if ((param_2 != 0) && ((uVar2 & 0x200) == 0)) {
        *(undefined4 *)(param_1 + 0x34) = 0;
        uVar3 = writeJournalHdr_constprop_0(param_1);
        if ((int)uVar3 != 0) goto LAB_0045138d;
      }
    }
  }
  plVar6 = *(long **)(param_1 + 0x118);
  for (lVar4 = *plVar6; lVar4 != 0; lVar4 = *(long *)(lVar4 + 0x38)) {
    *(ushort *)(lVar4 + 0x34) = *(ushort *)(lVar4 + 0x34) & 0xfff7;
  }
  plVar6[2] = plVar6[1];
  uVar3 = 0;
  *(undefined1 *)(param_1 + 0x15) = 4;
LAB_0045138d:
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar3;
}

