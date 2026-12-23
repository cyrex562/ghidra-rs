
logic_error_conflict * __thiscall
std::logic_error::logic_error(logic_error *this,logic_error_conflict *param_1)

{
  logic_error_conflict *plVar1;
  
  this->_padding_ = (longlong)&PTR__logic_error_140055738;
  plVar1 = *(logic_error_conflict **)(param_1 + 8);
  (this->__imp_).__imp_ = (char *)plVar1;
  LOCK();
  *(int *)(plVar1 + -8) = *(int *)(plVar1 + -8) + 1;
  UNLOCK();
  return plVar1;
}

