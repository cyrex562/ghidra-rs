
undefined2 computeCellSize(long param_1,int param_2)

{
  long lVar1;
  undefined2 uVar2;
  long lVar3;
  
  lVar1 = *(long *)(param_1 + 0x18);
  lVar3 = (long)param_2;
  uVar2 = (**(code **)(*(long *)(param_1 + 8) + 0x78))
                    (*(long *)(param_1 + 8),*(undefined8 *)(*(long *)(param_1 + 0x10) + lVar3 * 8));
  *(undefined2 *)(lVar1 + lVar3 * 2) = uVar2;
  return *(undefined2 *)(*(long *)(param_1 + 0x18) + lVar3 * 2);
}

