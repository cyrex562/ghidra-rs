
/* DWARF original prototype: void length_error(length_error * this, char * __s) */

void __thiscall std::length_error::length_error(length_error *this,char *__s)

{
  logic_error::logic_error(&this->super_logic_error,__s);
  (this->super_logic_error).super_exception._vptr_exception =
       (_func_int **)&PTR__logic_error_0104bd38;
  return;
}

