
/* std::length_error::length_error[abi:nie220108](char const*) */

void __thiscall std::length_error::length_error_abi_nie220108_(length_error *this,char *param_1)

{
  logic_error::logic_error(&this->super_logic_error,param_1);
  (this->super_logic_error).super_exception._vptr_exception =
       (_func_int **)&PTR__logic_error_0104bd38;
  return;
}

