
undefined8 btreeCursor(long param_1,uint param_2,int param_3,undefined8 param_4,undefined1 *param_5)

{
  undefined8 *puVar1;
  long lVar2;
  undefined8 uVar3;
  undefined1 uVar4;
  long lVar5;
  
  lVar5 = *(long *)(param_1 + 8);
  if ((param_3 != 0) && (*(long *)(lVar5 + 0x88) == 0)) {
    puVar1 = (undefined8 *)pcache1Alloc(*(undefined4 *)(lVar5 + 0x34));
    *(undefined8 **)(lVar5 + 0x88) = puVar1;
    if (puVar1 == (undefined8 *)0x0) {
      return 7;
    }
    *puVar1 = 0;
    *(long *)(lVar5 + 0x88) = *(long *)(lVar5 + 0x88) + 4;
  }
  if (param_2 < 2) {
    if (param_2 == 0) {
      sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x11196,&DAT_01004379);
      return 0xb;
    }
    param_2 = (uint)(*(int *)(lVar5 + 0x40) != 0);
  }
  param_5[0x54] = 0xff;
  lVar2 = *(long *)(lVar5 + 0x10);
  param_5[1] = param_3 != 0;
  uVar4 = 0;
  if (param_3 == 0) {
    uVar4 = 2;
  }
  *(uint *)(param_5 + 0x50) = param_2;
  *(undefined8 *)(param_5 + 0x80) = param_4;
  *(long *)(param_5 + 8) = param_1;
  *(long *)(param_5 + 0x20) = lVar5;
  param_5[2] = uVar4;
  if (lVar2 == 0) {
    uVar3 = 0;
  }
  else {
    do {
      if (*(uint *)(lVar2 + 0x50) == param_2) {
        *(byte *)(lVar2 + 1) = *(byte *)(lVar2 + 1) | 0x20;
        param_5[1] = param_5[1] | 0x20;
      }
      lVar2 = *(long *)(lVar2 + 0x28);
    } while (lVar2 != 0);
    uVar3 = *(undefined8 *)(lVar5 + 0x10);
  }
  *(undefined8 *)(param_5 + 0x28) = uVar3;
  *(undefined1 **)(lVar5 + 0x10) = param_5;
  *param_5 = 1;
  return 0;
}

