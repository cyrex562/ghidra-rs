
undefined8 btreeCursor(long param_1,uint param_2,int param_3,undefined8 param_4,undefined1 *param_5)

{
  long lVar1;
  long lVar2;
  long lVar3;
  undefined8 *puVar4;
  
  lVar1 = *(long *)(param_1 + 8);
  if ((param_3 != 0) && (*(long *)(lVar1 + 0x88) == 0)) {
    puVar4 = (undefined8 *)pcache1Alloc(*(undefined4 *)(lVar1 + 0x34));
    *(undefined8 **)(lVar1 + 0x88) = puVar4;
    if (puVar4 == (undefined8 *)0x0) {
      return 7;
    }
    *puVar4 = 0;
    *(long *)(lVar1 + 0x88) = *(long *)(lVar1 + 0x88) + 4;
  }
  if (param_2 < 2) {
    if (param_2 == 0) {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11196,
                  "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
      return 0xb;
    }
    param_2 = (uint)(*(int *)(lVar1 + 0x40) != 0);
  }
  param_5[0x54] = 0xff;
  param_5[1] = param_3 != 0;
  *(undefined8 *)(param_5 + 0x80) = param_4;
  param_5[2] = (param_3 == 0) * '\x02';
  lVar2 = *(long *)(lVar1 + 0x10);
  *(uint *)(param_5 + 0x50) = param_2;
  *(long *)(param_5 + 8) = param_1;
  *(long *)(param_5 + 0x20) = lVar1;
  if (lVar2 != 0) {
    lVar3 = lVar2;
    do {
      if (*(uint *)(lVar3 + 0x50) == param_2) {
        *(byte *)(lVar3 + 1) = *(byte *)(lVar3 + 1) | 0x20;
        param_5[1] = param_5[1] | 0x20;
      }
      lVar3 = *(long *)(lVar3 + 0x28);
    } while (lVar3 != 0);
  }
  *(long *)(param_5 + 0x28) = lVar2;
  *(undefined1 **)(lVar1 + 0x10) = param_5;
  *param_5 = 1;
  return 0;
}

