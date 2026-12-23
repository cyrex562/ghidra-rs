
void FUN_14000dd20(undefined8 *param_1)

{
  longlong *plVar1;
  
  plVar1 = (longlong *)*param_1;
  if ((*(byte *)((longlong)plVar1 + 9) & 0x24) == 0) {
    *(undefined2 *)(plVar1 + 1) = 1;
    return;
  }
  FUN_140032c20(plVar1);
  return;
}

