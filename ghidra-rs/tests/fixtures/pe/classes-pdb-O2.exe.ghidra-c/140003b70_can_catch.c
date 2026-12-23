
bool __thiscall
__cxxabiv1::__pbase_type_info::can_catch
          (__pbase_type_info *this,__shim_type_info *param_1,void **param_2)

{
  int iVar1;
  void *pvVar2;
  char *_Str1;
  char *_Str2;
  
  if ((this->__flags & 0x18) == 0) {
    if ((param_1 == (__shim_type_info *)0x0) ||
       (pvVar2 = __dynamic_cast(param_1,(__class_type_info *)&_ZTIN10__cxxabiv116__shim_type_infoE,
                                (__class_type_info *)&_ZTIN10__cxxabiv117__pbase_type_infoE,0),
       pvVar2 == (void *)0x0)) {
      return false;
    }
    if ((*(byte *)((longlong)pvVar2 + 0x10) & 0x18) == 0) {
      _Str1 = (char *)this->_padding_;
      _Str2 = *(char **)&param_1->field_0x8;
      if (_Str1 == _Str2) {
        return true;
      }
      goto LAB_140003b8f;
    }
  }
  if (this == (__pbase_type_info *)param_1) {
    return true;
  }
  _Str1 = (char *)this->_padding_;
  _Str2 = *(char **)&param_1->field_0x8;
LAB_140003b8f:
  iVar1 = strcmp(_Str1,_Str2);
  return iVar1 == 0;
}

