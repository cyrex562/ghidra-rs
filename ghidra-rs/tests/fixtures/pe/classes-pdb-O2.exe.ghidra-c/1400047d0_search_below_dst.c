
void __thiscall
__cxxabiv1::__class_type_info::search_below_dst
          (__class_type_info *this,__dynamic_cast_info *param_1,void *param_2,int param_3,
          bool param_4)

{
  __class_type_info *p_Var1;
  int iVar2;
  char *_Str2;
  char *_Str1;
  
  p_Var1 = param_1->static_type;
  if (param_4) {
    if (this == p_Var1) {
LAB_140004883:
      if ((param_2 == param_1->static_ptr) && (param_1->path_dynamic_ptr_to_static_ptr != 1)) {
        param_1->path_dynamic_ptr_to_static_ptr = param_3;
      }
      return;
    }
    _Str1 = *(char **)&this->field_0x8;
    iVar2 = strcmp(_Str1,*(char **)&p_Var1->field_0x8);
    if (iVar2 == 0) goto LAB_140004883;
    if (this == param_1->dst_type) goto LAB_140004853;
    _Str2 = *(char **)&param_1->dst_type->field_0x8;
  }
  else {
    _Str1 = *(char **)&this->field_0x8;
    if ((_Str1 == *(char **)&p_Var1->field_0x8) ||
       (iVar2 = strcmp(_Str1,*(char **)&p_Var1->field_0x8), iVar2 == 0)) goto LAB_140004883;
    _Str2 = *(char **)&param_1->dst_type->field_0x8;
    if (_Str1 == _Str2) goto LAB_140004853;
  }
  iVar2 = strcmp(_Str1,_Str2);
  if (iVar2 != 0) {
    return;
  }
LAB_140004853:
  if ((param_2 == param_1->dst_ptr_leading_to_static_ptr) ||
     (param_2 == param_1->dst_ptr_not_leading_to_static_ptr)) {
    if (param_3 == 1) {
      param_1->path_dynamic_ptr_to_dst_ptr = 1;
      return;
    }
    return;
  }
  param_1->path_dynamic_ptr_to_dst_ptr = param_3;
  param_1->dst_ptr_not_leading_to_static_ptr = param_2;
  param_1->number_to_dst_ptr = param_1->number_to_dst_ptr + 1;
  if ((param_1->number_to_static_ptr == 1) && (param_1->path_dst_ptr_to_static_ptr == 2)) {
    param_1->search_done = true;
  }
  param_1->is_dst_type_derived_from_static_type = 4;
  return;
}

