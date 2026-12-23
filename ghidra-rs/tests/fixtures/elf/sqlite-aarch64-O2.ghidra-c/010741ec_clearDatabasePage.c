
ulong clearDatabasePage(long param_1,undefined8 param_2,int param_3,long *param_4)

{
  undefined1 *puVar1;
  int iVar2;
  byte bVar3;
  uint uVar4;
  ulong uVar5;
  undefined8 uVar6;
  long *plVar7;
  code *pcVar8;
  long lVar9;
  undefined8 uVar10;
  long lVar11;
  long lVar12;
  ulong uVar13;
  long lVar14;
  undefined1 auStack_78 [16];
  uint local_68;
  ushort local_64;
  long local_48;
  
  if (*(uint *)(param_1 + 0x40) < (uint)param_2) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1258b,&DAT_01004379);
    return 0xb;
  }
  uVar5 = getAndInitPage(param_1,param_2,&local_48,0,0);
  if ((int)uVar5 != 0) {
    return uVar5;
  }
  if (((*(byte *)(param_1 + 0x20) >> 2 & 1) == 0) &&
     (*(short *)(*(long *)(local_48 + 0x70) + 0x36) != 1)) {
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x12592,&DAT_01004379);
    uVar4 = 0xb;
    goto LAB_010743f8;
  }
  uVar5 = (ulong)*(ushort *)(local_48 + 0x18);
  bVar3 = *(byte *)(local_48 + 9);
  if (*(ushort *)(local_48 + 0x18) != 0) {
    lVar12 = 0;
    uVar13 = 0;
    do {
      lVar14 = *(long *)(local_48 + 0x50);
      puVar1 = (undefined1 *)(*(long *)(local_48 + 0x60) + lVar12);
      uVar5 = (ulong)(CONCAT11(*puVar1,puVar1[1]) & *(ushort *)(local_48 + 0x1a));
      if (((*(char *)(local_48 + 8) == '\0') &&
          (uVar4 = (*(uint *)(lVar14 + uVar5) & 0xff00ff00) >> 8 |
                   (*(uint *)(lVar14 + uVar5) & 0xff00ff) << 8,
          uVar4 = clearDatabasePage(param_1,uVar4 >> 0x10 | uVar4 << 0x10,1,param_4), uVar4 != 0))
         || (((**(code **)(local_48 + 0x80))(local_48,lVar14 + uVar5,auStack_78),
             local_68 != local_64 &&
             (uVar4 = clearCellOverflow(local_48,lVar14 + uVar5,auStack_78), uVar4 != 0))))
      goto LAB_010743f8;
      uVar5 = (ulong)*(ushort *)(local_48 + 0x18);
      uVar13 = uVar13 + 1;
      lVar12 = lVar12 + 2;
    } while (uVar13 < uVar5);
  }
  if (*(char *)(local_48 + 8) == '\0') {
    uVar4 = *(uint *)(*(long *)(local_48 + 0x50) + (ulong)bVar3 + 8);
    uVar4 = (uVar4 & 0xff00ff00) >> 8 | (uVar4 & 0xff00ff) << 8;
    uVar4 = clearDatabasePage(param_1,uVar4 >> 0x10 | uVar4 << 0x10,1,param_4);
    if (uVar4 != 0) goto LAB_010743f8;
    if ((param_4 != (long *)0x0) && (*(char *)(local_48 + 1) == '\0')) {
      uVar5 = (ulong)*(ushort *)(local_48 + 0x18);
      goto LAB_01074340;
    }
  }
  else if (param_4 != (long *)0x0) {
LAB_01074340:
    *param_4 = *param_4 + uVar5;
  }
  if (param_3 == 0) {
    uVar4 = sqlite3PagerWrite(*(undefined8 *)(local_48 + 0x70));
    if (uVar4 == 0) {
      zeroPage(local_48,*(byte *)(*(long *)(local_48 + 0x50) + (ulong)bVar3) | 8);
      uVar4 = 0;
    }
  }
  else {
    uVar4 = freePage2(*(undefined8 *)(local_48 + 0x48),local_48,*(undefined4 *)(local_48 + 4));
  }
LAB_010743f8:
  lVar12 = *(long *)(local_48 + 0x70);
  if ((*(ushort *)(lVar12 + 0x34) >> 5 & 1) == 0) {
    sqlite3PcacheRelease();
  }
  else {
    lVar14 = *(long *)(lVar12 + 0x28);
    iVar2 = *(int *)(lVar12 + 0x30);
    uVar6 = *(undefined8 *)(lVar12 + 8);
    lVar9 = *(long *)(lVar14 + 0xc0);
    plVar7 = *(long **)(lVar14 + 0x48);
    lVar11 = *plVar7;
    uVar10 = *(undefined8 *)(lVar14 + 0xa8);
    *(int *)(lVar14 + 0x98) = *(int *)(lVar14 + 0x98) + -1;
    pcVar8 = *(code **)(lVar11 + 0x90);
    *(long *)(lVar14 + 0xa8) = lVar12;
    *(undefined8 *)(lVar12 + 0x20) = uVar10;
    (*pcVar8)(plVar7,lVar9 * (ulong)(iVar2 - 1),uVar6);
  }
  return (ulong)uVar4;
}

