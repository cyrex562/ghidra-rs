
int __cdecl __unw_get_reg(unw_cursor_t *param_1,int param_2,ulong64 *param_3)

{
  char cVar1;
  int iVar2;
  ulong64 uVar3;
  
  cVar1 = (**(code **)(param_1->data[0] + 0x10))();
  iVar2 = -0x198e;
  if (cVar1 != '\0') {
    uVar3 = (**(code **)(param_1->data[0] + 0x18))(param_1,param_2);
    *param_3 = uVar3;
    iVar2 = 0;
  }
  return iVar2;
}

