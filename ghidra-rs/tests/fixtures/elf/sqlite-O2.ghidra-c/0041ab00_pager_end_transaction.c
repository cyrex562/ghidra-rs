
uint pager_end_transaction(long *param_1,int param_2,int param_3)

{
  char cVar1;
  undefined1 *puVar2;
  code *pcVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  long *plVar9;
  undefined8 *puVar10;
  long lVar11;
  bool bVar12;
  long in_FS_OFFSET;
  long local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if ((*(byte *)((long)param_1 + 0x15) < 2) && (*(byte *)((long)param_1 + 0x16) < 2)) {
LAB_0041ad52:
    uVar6 = 0;
    goto LAB_0041ad60;
  }
  releaseAllSavepoints(param_1);
  plVar9 = (long *)param_1[10];
  puVar2 = (undefined1 *)*plVar9;
  if (puVar2 == (undefined1 *)0x0) goto LAB_0041ac40;
  if (puVar2 == MemJournalMethods) {
    puVar10 = (undefined8 *)plVar9[2];
    while (puVar10 != (undefined8 *)0x0) {
      puVar5 = (undefined8 *)*puVar10;
      sqlite3_free(puVar10);
      puVar10 = puVar5;
    }
    lVar11 = param_1[8];
    *plVar9 = 0;
    if (lVar11 == 0) goto LAB_0041ac67;
LAB_0041ac4a:
    if (*(int *)(lVar11 + 8) == 0) goto LAB_0041ac56;
    uVar6 = 0;
LAB_0041ad23:
    puVar10 = (undefined8 *)(lVar11 + 0x10);
    do {
      uVar4 = *puVar10;
      puVar10 = puVar10 + 1;
      sqlite3BitvecDestroy(uVar4);
    } while ((undefined8 *)(lVar11 + 0x200) != puVar10);
LAB_0041abe0:
    sqlite3_free(lVar11);
LAB_0041abe8:
    param_1[8] = 0;
    *(undefined4 *)((long)param_1 + 0x34) = 0;
    if (uVar6 != 0) goto LAB_0041abff;
LAB_0041ac70:
    plVar9 = (long *)param_1[0x23];
    lVar11 = *plVar9;
    if ((*(char *)((long)param_1 + 0x13) == '\0') &&
       (iVar7 = pagerFlushOnCommit(param_1,param_3), iVar7 == 0)) {
      for (; lVar11 != 0; lVar11 = *(long *)(lVar11 + 0x38)) {
        *(ushort *)(lVar11 + 0x34) = *(ushort *)(lVar11 + 0x34) & 0xfff3;
      }
      plVar9[2] = plVar9[1];
    }
    else if (lVar11 != 0) {
      do {
        sqlite3PcacheMakeClean(lVar11);
        lVar11 = *plVar9;
      } while (lVar11 != 0);
      plVar9 = (long *)param_1[0x23];
    }
    sqlite3PcacheTruncate(plVar9,(int)param_1[4]);
    lVar11 = param_1[0x24];
    if (lVar11 != 0) {
      if (*(char *)(lVar11 + 0x40) == '\0') {
        if (param_3 != 0) {
LAB_0041adbc:
          lVar11 = *(long *)param_1[9];
          if (lVar11 == 0) {
            if ((char)param_1[1] == '\0') {
              lVar11 = param_1[0x24];
              if (lVar11 != 0) goto LAB_0041ae30;
              *(undefined1 *)((long)param_1 + 0x15) = 1;
              *(undefined1 *)(param_1 + 3) = 0;
              *(char *)((long)param_1 + 0x17) = (char)param_1[2];
              uVar8 = 0;
              goto LAB_0041ae1b;
            }
          }
          else {
            uVar6 = (**(code **)(lVar11 + 0x50))((long *)param_1[9],0x16,0);
            if (uVar6 != 0xc) goto LAB_0041ade3;
            if ((char)param_1[1] == '\0') {
              uVar6 = 0;
              goto LAB_0041aded;
            }
          }
          *(undefined1 *)((long)param_1 + 0x15) = 1;
          *(undefined1 *)(param_1 + 3) = 0;
          goto LAB_0041ad52;
        }
        if ((char)param_1[1] != '\0') goto LAB_0041ae36;
LAB_0041ae30:
        if (*(char *)(lVar11 + 0x3f) == '\0') goto LAB_0041ae36;
        uVar6 = 0;
        goto LAB_0041ae7e;
      }
      uVar6 = 0;
      bVar12 = (bool)((byte)param_3 & 1);
      if (*(char *)(lVar11 + 0x3f) == '\0') {
LAB_0041ad92:
        (**(code **)(**(long **)(lVar11 + 8) + 0x70))(*(long **)(lVar11 + 8),0,1,9);
      }
      *(undefined1 *)(lVar11 + 0x40) = 0;
      *(undefined4 *)(lVar11 + 0x7c) = 0;
      *(undefined1 *)(lVar11 + 0x43) = 0;
LAB_0041adb7:
      if (bVar12 != false) goto LAB_0041adbc;
LAB_0041ade3:
      uVar8 = 0;
      if ((char)param_1[1] == '\0') goto LAB_0041aded;
      goto LAB_0041ae06;
    }
    if (param_3 != 0) {
      if (*(uint *)(param_1 + 5) <= *(uint *)(param_1 + 4)) goto LAB_0041adbc;
      uVar6 = pager_truncate(param_1);
      bVar12 = uVar6 == 0;
      goto LAB_0041adb7;
    }
    if ((char)param_1[1] == '\0') {
      uVar6 = 0;
      goto LAB_0041aff0;
    }
LAB_0041ae36:
    *(undefined1 *)((long)param_1 + 0x15) = 1;
    uVar8 = 0;
    *(undefined1 *)(param_1 + 3) = 0;
  }
  else {
    cVar1 = *(char *)((long)param_1 + 9);
    if (cVar1 == '\x03') {
      if (param_1[0xc] == 0) goto LAB_0041ac40;
      uVar6 = (**(code **)(puVar2 + 0x20))(plVar9,0);
      if (uVar6 != 0) goto LAB_0041af5f;
      if ((*(char *)((long)param_1 + 0xc) != '\0') &&
         (uVar6 = (uint)*(byte *)((long)param_1 + 0xe), *(byte *)((long)param_1 + 0xe) != 0)) {
        uVar6 = (**(code **)(*(long *)param_1[10] + 0x28))((long *)param_1[10],uVar6);
        param_1[0xc] = 0;
        goto LAB_0041abc7;
      }
LAB_0041b100:
      param_1[0xc] = 0;
      lVar11 = param_1[8];
      if (lVar11 == 0) goto LAB_0041ac67;
      if (*(int *)(lVar11 + 8) != 0) goto LAB_0041ad23;
LAB_0041ac56:
      sqlite3_free(lVar11);
      param_1[8] = 0;
LAB_0041ac67:
      *(undefined4 *)((long)param_1 + 0x34) = 0;
      goto LAB_0041ac70;
    }
    if ((cVar1 != '\x01') && (((char)param_1[1] == '\0' || (cVar1 == '\x05')))) {
      lVar11 = param_1[2];
      (**(code **)(puVar2 + 8))(plVar9);
      *plVar9 = 0;
      if ((char)lVar11 == '\0') {
        pcVar3 = *(code **)(*param_1 + 0x30);
        if (pcVar3 != (code *)0x0) {
          uVar6 = (*pcVar3)(*param_1,param_1[0x1b],*(undefined1 *)((long)param_1 + 0xd));
          goto LAB_0041abc7;
        }
      }
LAB_0041ac40:
      lVar11 = param_1[8];
      if (lVar11 != 0) goto LAB_0041ac4a;
      goto LAB_0041ac67;
    }
    if ((param_2 == 0) && ((char)param_1[2] == '\0')) {
      if (param_1[0xc] == 0) goto LAB_0041ac40;
      lVar11 = param_1[0x19];
      if (lVar11 == 0) goto LAB_0041aed6;
      uVar6 = (**(code **)(puVar2 + 0x18))(plVar9,zeroHdr_72,0x1c,0);
    }
    else {
      if (param_1[0xc] == 0) goto LAB_0041ac40;
      lVar11 = param_1[0x19];
LAB_0041aed6:
      uVar6 = (**(code **)(puVar2 + 0x20))(plVar9,0);
    }
    if (uVar6 == 0) {
      bVar12 = true;
      if (*(char *)((long)param_1 + 0xb) == '\0') {
        uVar6 = (**(code **)(*(long *)param_1[10] + 0x28))
                          ((long *)param_1[10],*(byte *)((long)param_1 + 0xe) | 0x10);
        bVar12 = uVar6 == 0;
      }
      if ((0 < lVar11) && (bVar12)) {
        uVar6 = (**(code **)(*(long *)param_1[10] + 0x30))((long *)param_1[10],&local_48);
        if (uVar6 != 0) goto LAB_0041af5f;
        if (local_48 <= lVar11) goto LAB_0041b100;
        uVar6 = (**(code **)(*(long *)param_1[10] + 0x20))((long *)param_1[10],lVar11);
      }
      param_1[0xc] = 0;
LAB_0041abc7:
      lVar11 = param_1[8];
      if (lVar11 != 0) {
        if (*(int *)(lVar11 + 8) != 0) goto LAB_0041ad23;
        goto LAB_0041abe0;
      }
      goto LAB_0041abe8;
    }
LAB_0041af5f:
    param_1[0xc] = 0;
    lVar11 = param_1[8];
    if (lVar11 == 0) {
      *(undefined4 *)((long)param_1 + 0x34) = 0;
    }
    else {
      if (*(int *)(lVar11 + 8) != 0) goto LAB_0041ad23;
      sqlite3_free(lVar11);
      param_1[8] = 0;
      *(undefined4 *)((long)param_1 + 0x34) = 0;
    }
LAB_0041abff:
    lVar11 = param_1[0x24];
    if (lVar11 == 0) {
      if ((char)param_1[1] != '\0') {
LAB_0041ac2c:
        *(undefined1 *)((long)param_1 + 0x15) = 1;
        *(undefined1 *)(param_1 + 3) = 0;
        goto LAB_0041ad60;
      }
      goto LAB_0041aff0;
    }
    if (*(char *)(lVar11 + 0x40) == '\0') {
      if (((char)param_1[1] != '\0') || (*(char *)(lVar11 + 0x3f) == '\0')) goto LAB_0041ac2c;
      goto LAB_0041ae7e;
    }
    bVar12 = false;
    if (*(char *)(lVar11 + 0x3f) == '\0') goto LAB_0041ad92;
    *(undefined1 *)(lVar11 + 0x40) = 0;
    *(undefined4 *)(lVar11 + 0x7c) = 0;
    *(undefined1 *)(lVar11 + 0x43) = 0;
    if ((char)param_1[1] != '\0') goto LAB_0041ac2c;
LAB_0041aded:
    lVar11 = param_1[0x24];
    if (lVar11 == 0) {
LAB_0041aff0:
      uVar8 = 0;
      lVar11 = *(long *)param_1[9];
      if (lVar11 != 0) {
        uVar8 = 0;
        if (*(char *)((long)param_1 + 0x11) == '\0') {
          uVar8 = (**(code **)(lVar11 + 0x40))((long *)param_1[9],1);
        }
        if (*(char *)((long)param_1 + 0x16) != '\x05') {
          *(undefined1 *)((long)param_1 + 0x16) = 1;
        }
      }
      *(char *)((long)param_1 + 0x17) = (char)param_1[2];
    }
    else {
      if (*(char *)(lVar11 + 0x3f) != '\0') {
LAB_0041ae7e:
        *(undefined1 *)(lVar11 + 0x3f) = 0;
        iVar7 = (**(code **)(**(long **)(lVar11 + 8) + 0x70))
                          (*(long **)(lVar11 + 8),*(short *)(lVar11 + 0x3c) + 3,1,6);
        if (iVar7 != 0) {
          *(undefined1 *)(lVar11 + 0x3f) = 1;
          uVar8 = 0;
          goto LAB_0041ae06;
        }
        if (*(char *)(lVar11 + 0x3f) == '\0') goto LAB_0041aff0;
      }
      uVar8 = 0;
    }
LAB_0041ae06:
    *(undefined1 *)((long)param_1 + 0x15) = 1;
    *(undefined1 *)(param_1 + 3) = 0;
    if (uVar6 != 0) goto LAB_0041ad60;
  }
LAB_0041ae1b:
  uVar6 = uVar8;
LAB_0041ad60:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return uVar6;
}

