
void FUN_140028b00(longlong param_1)

{
  longlong lVar1;
  
  *(int *)(param_1 + 0x84) = *(int *)(param_1 + 0x84) + 1;
  for (lVar1 = *(longlong *)(param_1 + 0x70); lVar1 != 0; lVar1 = *(longlong *)(lVar1 + 0x40)) {
    *(undefined4 *)(lVar1 + 0x18) = 1;
  }
  FUN_140028b40(*(undefined8 **)(param_1 + 0x118),0);
  return;
}

