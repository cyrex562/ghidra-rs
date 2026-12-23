
int __cdecl __unw_get_fpreg(unw_cursor_t *param_1,int param_2,double *param_3)

{
  char cVar1;
  int iVar2;
  double dVar3;
  
  cVar1 = (**(code **)(param_1->data[0] + 0x28))();
  iVar2 = -0x198e;
  if (cVar1 != '\0') {
    dVar3 = (double)(**(code **)(param_1->data[0] + 0x30))(param_1,param_2);
    *param_3 = dVar3;
    iVar2 = 0;
  }
  return iVar2;
}

