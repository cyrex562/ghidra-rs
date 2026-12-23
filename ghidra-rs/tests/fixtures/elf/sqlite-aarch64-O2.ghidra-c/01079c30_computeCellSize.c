
void computeCellSize(long param_1,int param_2)

{
  undefined2 uVar1;
  
  uVar1 = (**(code **)(*(long *)(param_1 + 8) + 0x78))
                    (*(long *)(param_1 + 8),
                     *(undefined8 *)(*(long *)(param_1 + 0x10) + (long)param_2 * 8));
  *(undefined2 *)(*(long *)(param_1 + 0x18) + (long)param_2 * 2) = uVar1;
  return;
}

