
/* std::__cxx11::string::_M_mutate(unsigned long, unsigned long, char const*, unsigned long) */

void __thiscall
std::__cxx11::string::_M_mutate
          (string *this,ulong param_1,ulong param_2,char *param_3,ulong param_4)

{
  long lVar1;
  ulong uVar2;
  char *pcVar3;
  long in_FS_OFFSET;
  ulong local_28;
  ulong local_20;
  char *local_18;
  long local_10;
  
  local_10 = *(long *)(in_FS_OFFSET + 0x28);
  lVar1 = length(this);
  local_20 = (lVar1 - param_1) - param_2;
  lVar1 = length(this);
  local_28 = (lVar1 + param_4) - param_2;
  uVar2 = capacity(this);
  local_18 = (char *)_M_create(this,&local_28,uVar2);
  if (param_1 != 0) {
    pcVar3 = (char *)_M_data(this);
    _S_copy(local_18,pcVar3,param_1);
  }
  if ((param_3 != (char *)0x0) && (param_4 != 0)) {
    _S_copy(local_18 + param_1,param_3,param_4);
  }
  if (local_20 != 0) {
    lVar1 = _M_data(this);
    _S_copy(local_18 + param_1 + param_4,(char *)(lVar1 + param_2 + param_1),local_20);
  }
  _M_dispose(this);
  _M_data(this,local_18);
  _M_capacity(this,local_28);
  if (local_10 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

