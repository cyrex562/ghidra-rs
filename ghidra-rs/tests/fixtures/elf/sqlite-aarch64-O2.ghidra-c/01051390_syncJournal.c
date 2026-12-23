
ulong syncJournal(long param_1,int param_2)

{
  undefined4 uVar1;
  int iVar2;
  uint uVar3;
  ulong uVar4;
  long *plVar5;
  long lVar6;
  bool bVar7;
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined8 local_50;
  undefined4 local_48;
  long local_28;
  
  if (*(uint *)(param_1 + 0x30) != 0) {
    return (ulong)*(uint *)(param_1 + 0x30);
  }
  if (*(long *)(param_1 + 0x120) == 0) {
    while( true ) {
      if ((3 < *(byte *)(param_1 + 0x16)) && (*(byte *)(param_1 + 0x16) != 5)) goto LAB_01051414;
      if (*(char *)(param_1 + 0x11) != '\0') break;
      uVar4 = (**(code **)(**(long **)(param_1 + 0x48) + 0x38))(*(long **)(param_1 + 0x48),4);
      if ((int)uVar4 != 5) {
        if ((int)uVar4 != 0) {
          return uVar4;
        }
        break;
      }
      iVar2 = (**(code **)(param_1 + 0xe0))(*(undefined8 *)(param_1 + 0xe8));
      if (iVar2 == 0) {
        return 5;
      }
    }
    *(undefined1 *)(param_1 + 0x16) = 4;
  }
LAB_01051414:
  if (*(char *)(param_1 + 0xb) != '\0') goto LAB_0105143c;
  if ((**(long **)(param_1 + 0x50) == 0) || (*(char *)(param_1 + 9) == '\x04')) {
    *(undefined8 *)(param_1 + 0x68) = *(undefined8 *)(param_1 + 0x60);
    goto LAB_0105143c;
  }
  if (**(long **)(param_1 + 0x48) == 0) {
    uVar3 = 0;
LAB_010514b8:
    uVar1 = *(undefined4 *)(param_1 + 0x34);
    auVar8._4_4_ = uVar1;
    auVar8._0_4_ = uVar1;
    auVar8._8_4_ = uVar1;
    auVar8._12_4_ = uVar1;
    auVar9._8_8_ = 0xfffffff8;
    auVar9._0_8_ = 0xfffffff0ffffffe8;
    auVar9 = NEON_ushl(auVar8,auVar9,4);
    local_50 = 0xd763a120f905d5d9;
    local_48 = CONCAT13(auVar9[0xc],CONCAT12(auVar9[8],CONCAT11(auVar9[4],auVar9[0])));
    if (*(long *)(param_1 + 0x60) == 0) {
      lVar6 = 0;
    }
    else {
      uVar4 = (ulong)*(uint *)(param_1 + 0xb8);
      lVar6 = 0;
      if (uVar4 != 0) {
        lVar6 = (*(long *)(param_1 + 0x60) + -1) / (long)uVar4;
      }
      lVar6 = uVar4 + uVar4 * lVar6;
    }
    uVar4 = (**(code **)(**(long **)(param_1 + 0x50) + 0x10))
                      (*(long **)(param_1 + 0x50),&local_28,8,lVar6);
    iVar2 = (int)uVar4;
    if (iVar2 == 0) {
      if (local_28 == -0x289c5edf06fa2a27) {
        uVar4 = (**(code **)(**(long **)(param_1 + 0x50) + 0x18))
                          (*(long **)(param_1 + 0x50),&syncJournal_zerobyte,1,lVar6);
        iVar2 = (int)uVar4;
        goto joined_r0x01051610;
      }
    }
    else {
joined_r0x01051610:
      if ((iVar2 != 0x20a) && ((int)uVar4 != 0)) {
        return uVar4;
      }
    }
    if (((((uVar3 >> 10 & 1) == 0) && (*(char *)(param_1 + 0xc) != '\0')) &&
        (*(char *)(param_1 + 0xe) != '\0')) &&
       (uVar4 = (**(code **)(**(long **)(param_1 + 0x50) + 0x28))(), (int)uVar4 != 0)) {
      return uVar4;
    }
    uVar4 = (**(code **)(**(long **)(param_1 + 0x50) + 0x18))
                      (*(long **)(param_1 + 0x50),&local_50,0xc,*(undefined8 *)(param_1 + 0x68));
    if ((int)uVar4 != 0) {
      return uVar4;
    }
    bVar7 = false;
  }
  else {
    uVar3 = (**(code **)(**(long **)(param_1 + 0x48) + 0x60))();
    if ((uVar3 >> 9 & 1) == 0) goto LAB_010514b8;
    bVar7 = true;
  }
  if ((((uVar3 >> 10 & 1) == 0) && (*(char *)(param_1 + 0xe) != '\0')) &&
     (uVar4 = (**(code **)(**(long **)(param_1 + 0x50) + 0x28))(), (int)uVar4 != 0)) {
    return uVar4;
  }
  if (param_2 == 0) {
    bVar7 = true;
  }
  *(undefined8 *)(param_1 + 0x68) = *(undefined8 *)(param_1 + 0x60);
  if (!bVar7) {
    *(undefined4 *)(param_1 + 0x34) = 0;
    uVar4 = writeJournalHdr(param_1);
    if ((int)uVar4 != 0) {
      return uVar4;
    }
  }
LAB_0105143c:
  plVar5 = *(long **)(param_1 + 0x118);
  for (lVar6 = *plVar5; lVar6 != 0; lVar6 = *(long *)(lVar6 + 0x38)) {
    *(ushort *)(lVar6 + 0x34) = *(ushort *)(lVar6 + 0x34) & 0xfff7;
  }
  lVar6 = plVar5[1];
  *(undefined1 *)(param_1 + 0x15) = 4;
  plVar5[2] = lVar6;
  return 0;
}

