
void FUN_140043780(longlong param_1,int param_2,int param_3,undefined4 param_4)

{
  longlong lVar1;
  undefined8 *puVar2;
  
  lVar1 = *(longlong *)(*(longlong *)(param_1 + 0x20) + 0x18 + (longlong)param_2 * 0x20);
  for (puVar2 = *(undefined8 **)(lVar1 + 0x10); puVar2 != (undefined8 *)0x0;
      puVar2 = (undefined8 *)*puVar2) {
    if (*(int *)(puVar2[2] + 0x28) == param_3) {
      *(undefined4 *)(puVar2[2] + 0x28) = param_4;
    }
  }
  for (puVar2 = *(undefined8 **)(lVar1 + 0x28); puVar2 != (undefined8 *)0x0;
      puVar2 = (undefined8 *)*puVar2) {
    if (*(int *)(puVar2[2] + 0x58) == param_3) {
      *(undefined4 *)(puVar2[2] + 0x58) = param_4;
    }
  }
  return;
}

