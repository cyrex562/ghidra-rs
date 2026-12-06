
undefined4 small_swap(undefined4 param_1)

{
  undefined2 local_1c;
  undefined2 uStack_1a;
  undefined4 local_c;
  
  uStack_1a = (undefined2)((uint)param_1 >> 0x10);
  local_1c = (undefined2)param_1;
  local_c = CONCAT22(local_1c,uStack_1a);
  return local_c;
}

