
/* std::length_error::length_error[abi:nie220108](char const*) */

void __thiscall std::length_error::length_error_abi_nie220108_(length_error *this,char *param_1)

{
  long *plVar1;
  
  plVar1 = (long *)logic_error::logic_error((logic_error *)this,param_1);
  *plVar1 = (long)(PTR_vtable_100028088 + 0x10);
  return;
}

