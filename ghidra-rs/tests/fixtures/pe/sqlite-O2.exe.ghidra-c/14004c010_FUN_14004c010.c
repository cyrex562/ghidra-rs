
void FUN_14004c010(longlong param_1,int param_2)

{
  undefined2 uVar1;
  
  uVar1 = (**(code **)(*(longlong *)(param_1 + 8) + 0x78))
                    (*(longlong *)(param_1 + 8),
                     *(undefined8 *)(*(longlong *)(param_1 + 0x10) + (longlong)param_2 * 8));
  *(undefined2 *)(*(longlong *)(param_1 + 0x18) + (longlong)param_2 * 2) = uVar1;
  return;
}

