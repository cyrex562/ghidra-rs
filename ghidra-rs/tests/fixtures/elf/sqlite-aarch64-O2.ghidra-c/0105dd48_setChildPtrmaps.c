
ulong setChildPtrmaps(char *param_1)

{
  uint *puVar1;
  undefined4 uVar2;
  uint uVar3;
  char cVar4;
  ushort uVar5;
  ulong uVar6;
  undefined8 uVar7;
  long lVar8;
  uint local_7c;
  undefined1 auStack_78 [16];
  uint local_68;
  ushort local_64;
  ushort local_62;
  
  uVar7 = *(undefined8 *)(param_1 + 0x48);
  uVar2 = *(undefined4 *)(param_1 + 4);
  if (*param_1 == '\0') {
    uVar6 = btreeInitPage(param_1);
    local_7c = (uint)uVar6;
    if (local_7c != 0) {
      return uVar6;
    }
  }
  else {
    local_7c = 0;
  }
  uVar5 = *(ushort *)(param_1 + 0x18);
  if ((ulong)uVar5 != 0) {
    lVar8 = 0;
    do {
      puVar1 = (uint *)(*(long *)(param_1 + 0x50) +
                       (ulong)(CONCAT11(*(undefined1 *)(*(long *)(param_1 + 0x60) + lVar8),
                                        ((undefined1 *)(*(long *)(param_1 + 0x60) + lVar8))[1]) &
                              *(ushort *)(param_1 + 0x1a)));
      if (local_7c == 0) {
        (**(code **)(param_1 + 0x80))(param_1,puVar1,auStack_78);
        if (local_68 <= local_64) goto LAB_0105de44;
        if (*(uint **)(param_1 + 0x58) < puVar1 ||
            (uint *)((long)puVar1 + (ulong)local_64) <= *(uint **)(param_1 + 0x58)) {
          uVar3 = *(uint *)((long)puVar1 + ((ulong)local_62 - 4));
          uVar3 = (uVar3 & 0xff00ff00) >> 8 | (uVar3 & 0xff00ff) << 8;
          ptrmapPut(*(undefined8 *)(param_1 + 0x48),uVar3 >> 0x10 | uVar3 << 0x10,3,
                    *(undefined4 *)(param_1 + 4),&local_7c);
          goto LAB_0105de44;
        }
        sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x105a9,&DAT_01004379);
        local_7c = 0xb;
        cVar4 = param_1[8];
      }
      else {
LAB_0105de44:
        cVar4 = param_1[8];
      }
      if (cVar4 == '\0') {
        uVar3 = (*puVar1 & 0xff00ff00) >> 8 | (*puVar1 & 0xff00ff) << 8;
        ptrmapPut(uVar7,uVar3 >> 0x10 | uVar3 << 0x10,5,uVar2,&local_7c);
      }
      lVar8 = lVar8 + 2;
    } while ((ulong)uVar5 * 2 != lVar8);
  }
  if (param_1[8] == '\0') {
    uVar3 = *(uint *)(*(long *)(param_1 + 0x50) + (ulong)(byte)param_1[9] + 8);
    uVar3 = (uVar3 & 0xff00ff00) >> 8 | (uVar3 & 0xff00ff) << 8;
    ptrmapPut(uVar7,uVar3 >> 0x10 | uVar3 << 0x10,5,uVar2,&local_7c);
  }
  return (ulong)local_7c;
}

