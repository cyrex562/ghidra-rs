
void __thiscall
__cxxabiv1::__si_class_type_info::search_below_dst
          (__si_class_type_info *this,__dynamic_cast_info *param_1,void *param_2,int param_3,
          bool param_4)

{
  __si_class_type_info *p_Var1;
  int iVar2;
  char *_Str2;
  char *_Str1;
  
  p_Var1 = (__si_class_type_info *)param_1->static_type;
  if (param_4) {
    if (this == p_Var1) {
LAB_14000472a:
      if ((param_2 == param_1->static_ptr) && (param_1->path_dynamic_ptr_to_static_ptr != 1)) {
        param_1->path_dynamic_ptr_to_static_ptr = param_3;
      }
      return;
    }
    _Str1 = (char *)this->_padding_;
    iVar2 = strcmp(_Str1,(char *)p_Var1->_padding_);
    if (iVar2 == 0) goto LAB_14000472a;
    if (this == (__si_class_type_info *)param_1->dst_type) goto LAB_140004743;
    _Str2 = (char *)((__si_class_type_info *)param_1->dst_type)->_padding_;
  }
  else {
    _Str1 = (char *)this->_padding_;
    if ((_Str1 == (char *)p_Var1->_padding_) ||
       (iVar2 = strcmp(_Str1,(char *)p_Var1->_padding_), iVar2 == 0)) goto LAB_14000472a;
    _Str2 = *(char **)&param_1->dst_type->field_0x8;
    if (_Str1 == _Str2) goto LAB_140004743;
  }
  iVar2 = strcmp(_Str1,_Str2);
  if (iVar2 != 0) {
                    /* WARNING: Could not recover jumptable at 0x000140004727. Too many branches */
                    /* WARNING: Treating indirect jump as call */
    (**(code **)(*(longlong *)this->__base_type + 0x30))(this->__base_type,param_1,param_2,param_3);
    return;
  }
LAB_140004743:
  if ((param_2 == param_1->dst_ptr_leading_to_static_ptr) ||
     (param_2 == param_1->dst_ptr_not_leading_to_static_ptr)) {
    if (param_3 == 1) {
      param_1->path_dynamic_ptr_to_dst_ptr = 1;
      return;
    }
    return;
  }
  param_1->path_dynamic_ptr_to_dst_ptr = param_3;
  if (param_1->is_dst_type_derived_from_static_type != 4) {
    param_1->found_our_static_ptr = false;
    param_1->found_any_static_type = false;
    (**(code **)(*(longlong *)this->__base_type + 0x28))
              (this->__base_type,param_1,param_2,param_2,1,param_4);
    if (param_1->found_any_static_type == true) {
      param_1->is_dst_type_derived_from_static_type = 3;
      if (param_1->found_our_static_ptr != false) {
        return;
      }
    }
    else {
      param_1->is_dst_type_derived_from_static_type = 4;
    }
  }
  param_1->dst_ptr_not_leading_to_static_ptr = param_2;
  param_1->number_to_dst_ptr = param_1->number_to_dst_ptr + 1;
  if (param_1->number_to_static_ptr != 1) {
    return;
  }
  if (param_1->path_dst_ptr_to_static_ptr == 2) {
    param_1->search_done = true;
    return;
  }
  return;
}

