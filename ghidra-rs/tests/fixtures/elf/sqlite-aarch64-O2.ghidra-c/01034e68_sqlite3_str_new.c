
undefined1 * sqlite3_str_new(long param_1)

{
  int iVar1;
  undefined1 *puVar2;
  undefined4 uVar3;
  
  iVar1 = sqlite3_initialize();
  if ((iVar1 == 0) &&
     (puVar2 = (undefined1 *)sqlite3Malloc(0x20), (undefined8 *)puVar2 != (undefined8 *)0x0)) {
    if (param_1 == 0) {
      uVar3 = 1000000000;
    }
    else {
      uVar3 = *(undefined4 *)(param_1 + 0x88);
    }
    *(undefined8 *)puVar2 = 0;
    *(undefined8 *)((long)puVar2 + 8) = 0;
    *(undefined4 *)((long)puVar2 + 0x10) = 0;
    *(undefined4 *)((long)puVar2 + 0x14) = uVar3;
    *(undefined4 *)((long)puVar2 + 0x18) = 0;
    *(undefined2 *)((long)puVar2 + 0x1c) = 0;
  }
  else {
    puVar2 = sqlite3OomStr;
  }
  return puVar2;
}

