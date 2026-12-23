
int __cdecl __unw_set_reg(unw_cursor_t *param_1,int param_2,ulong64 param_3)

{
  char cVar1;
  int iVar2;
  longlong lVar3;
  undefined1 local_68 [32];
  longlong local_48;
  
  cVar1 = (**(code **)(param_1->data[0] + 0x10))();
  iVar2 = -0x198e;
  if (cVar1 != '\0') {
    if (param_2 == -1) {
      (**(code **)(param_1->data[0] + 0x48))(param_1,local_68);
      lVar3 = (**(code **)(param_1->data[0] + 0x18))(param_1,0xfffffffe);
      if (local_48 != 0) {
        (**(code **)(param_1->data[0] + 0x20))(param_1,0xfffffffe,local_48 + lVar3);
      }
      (**(code **)(param_1->data[0] + 0x20))(param_1,0xffffffff,param_3);
      (**(code **)(param_1->data[0] + 0x68))(param_1,0);
    }
    else {
      (**(code **)(param_1->data[0] + 0x20))(param_1,param_2,param_3);
    }
    iVar2 = 0;
  }
  return iVar2;
}

