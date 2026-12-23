
int __cdecl __unw_is_signal_frame(unw_cursor_t *param_1)

{
  byte bVar1;
  
  bVar1 = (**(code **)(param_1->data[0] + 0x58))();
  return (int)bVar1;
}

