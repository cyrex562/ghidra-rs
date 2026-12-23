
void whereLoopClear(long param_1,long param_2)

{
  int iVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  
  puVar3 = *(undefined8 **)(param_2 + 0x38);
  if (puVar3 == (undefined8 *)(param_2 + 0x48)) goto LAB_010cd228;
  if (param_1 != 0) {
    if (*(long *)(param_1 + 0x2f8) != 0) {
      measureAllocationSize(param_1,puVar3);
      goto LAB_010cd228;
    }
    if (puVar3 < *(undefined8 **)(param_1 + 0x1e8)) {
      if (*(undefined8 **)(param_1 + 0x1d8) <= puVar3) {
        uVar2 = *(undefined8 *)(param_1 + 0x1d0);
        *(undefined8 **)(param_1 + 0x1d0) = puVar3;
        *puVar3 = uVar2;
        goto LAB_010cd228;
      }
      if (*(undefined8 **)(param_1 + 0x1e0) <= puVar3) {
        uVar2 = *(undefined8 *)(param_1 + 0x1c0);
        *(undefined8 **)(param_1 + 0x1c0) = puVar3;
        *puVar3 = uVar2;
        goto LAB_010cd228;
      }
    }
  }
  if (puVar3 != (undefined8 *)0x0) {
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(puVar3);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar3);
  }
LAB_010cd228:
  whereLoopClearUnion(param_1,param_2);
  *(undefined8 **)(param_2 + 0x38) = (undefined8 *)(param_2 + 0x48);
  *(undefined2 *)(param_2 + 0x2c) = 0;
  *(undefined2 *)(param_2 + 0x30) = 3;
  *(undefined4 *)(param_2 + 0x28) = 0;
  return;
}

