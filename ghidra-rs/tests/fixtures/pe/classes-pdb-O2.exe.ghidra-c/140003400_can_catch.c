
bool __thiscall
__cxxabiv1::__fundamental_type_info::can_catch
          (__fundamental_type_info *this,__shim_type_info *param_1,void **param_2)

{
  int iVar1;
  bool bVar2;
  
  if (*(char **)&this->field_0x8 == *(char **)&param_1->field_0x8) {
    bVar2 = true;
  }
  else {
    iVar1 = strcmp(*(char **)&this->field_0x8,*(char **)&param_1->field_0x8);
    bVar2 = iVar1 == 0;
  }
  return bVar2;
}

