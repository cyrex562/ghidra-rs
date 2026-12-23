
int __cdecl __unw_is_fpreg(unw_cursor_t *param_1,int param_2)

{
  byte bVar1;
  
  bVar1 = (**(code **)(param_1->data[0] + 0x28))();
  return (int)bVar1;
}

