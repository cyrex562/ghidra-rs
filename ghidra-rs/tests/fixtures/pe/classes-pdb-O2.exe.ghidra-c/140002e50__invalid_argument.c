
void __thiscall std::invalid_argument::~invalid_argument(invalid_argument *this)

{
  int *piVar1;
  longlong lVar2;
  
  *(undefined ***)this = &PTR__logic_error_140055738;
  lVar2 = *(longlong *)&this->field_0x8;
  LOCK();
  piVar1 = (int *)(lVar2 + -8);
  *piVar1 = *piVar1 + -1;
  UNLOCK();
  if (*piVar1 < 0) {
    operator_delete((void *)(lVar2 + -0x18));
  }
  exception::~exception((exception *)this);
  operator_delete(this);
  return;
}

