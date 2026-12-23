
void FUN_140029520(undefined8 param_1,longlong param_2,ulonglong *param_3)

{
  undefined8 uVar1;
  
  uVar1 = FUN_140029720((byte *)(param_2 + 4),param_3);
  *(ushort *)((longlong)param_3 + 0x16) = (ushort)(byte)((char)uVar1 + 4);
  *(undefined4 *)(param_3 + 2) = 0;
  *(undefined2 *)((longlong)param_3 + 0x14) = 0;
  param_3[1] = 0;
  return;
}

