
undefined8 * FUN_140005d20(longlong param_1,undefined8 param_2,longlong *param_3,longlong param_4)

{
  undefined8 uVar1;
  undefined8 *puVar2;
  undefined4 uVar3;
  undefined8 *puVar4;
  
  uVar1 = FUN_1400020d0(param_1,param_2,param_3,param_4);
  puVar4 = (undefined8 *)&DAT_14011cbd0;
  if ((int)uVar1 == 0) {
    puVar2 = (undefined8 *)FUN_140002c10(0x20);
    if (puVar2 != (undefined8 *)0x0) {
      if (param_1 == 0) {
        uVar3 = 1000000000;
      }
      else {
        uVar3 = *(undefined4 *)(param_1 + 0x88);
      }
      *puVar2 = 0;
      puVar2[1] = 0;
      *(undefined4 *)(puVar2 + 2) = 0;
      *(undefined4 *)((longlong)puVar2 + 0x14) = uVar3;
      *(undefined4 *)(puVar2 + 3) = 0;
      *(undefined2 *)((longlong)puVar2 + 0x1c) = 0;
      puVar4 = puVar2;
    }
  }
  return puVar4;
}

