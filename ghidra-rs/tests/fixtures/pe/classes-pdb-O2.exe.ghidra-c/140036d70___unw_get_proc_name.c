
int __cdecl
__unw_get_proc_name(unw_cursor_t *param_1,char *param_2,ulong64 param_3,ulong64 *param_4)

{
  char cVar1;
  int iVar2;
  
  cVar1 = (**(code **)(param_1->data[0] + 0x60))();
  iVar2 = -0x198c;
  if (cVar1 != '\0') {
    iVar2 = 0;
  }
  return iVar2;
}

