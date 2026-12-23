
void __thiscall
__cxxabiv1::__si_class_type_info::search_above_dst
          (__si_class_type_info *this,__dynamic_cast_info *param_1,void *param_2,void *param_3,
          int param_4,bool param_5)

{
  __si_class_type_info *p_Var1;
  int iVar2;
  char *_Str1;
  char *_Str2;
  
  p_Var1 = (__si_class_type_info *)param_1->static_type;
  if (param_5) {
    if (this != p_Var1) {
      _Str1 = (char *)this->_padding_;
      _Str2 = (char *)p_Var1->_padding_;
LAB_140004ae7:
      iVar2 = strcmp(_Str1,_Str2);
      if (iVar2 != 0) {
                    /* WARNING: Could not recover jumptable at 0x000140004b10. Too many branches */
                    /* WARNING: Treating indirect jump as call */
        (**(code **)(*(longlong *)this->__base_type + 0x28))
                  (this->__base_type,param_1,param_2,param_3);
        return;
      }
    }
  }
  else {
    _Str1 = (char *)this->_padding_;
    _Str2 = (char *)p_Var1->_padding_;
    if (_Str1 != _Str2) goto LAB_140004ae7;
  }
  param_1->found_any_static_type = true;
  if (param_3 != param_1->static_ptr) {
    return;
  }
  param_1->found_our_static_ptr = true;
  if (param_1->dst_ptr_leading_to_static_ptr == (void *)0x0) {
    param_1->dst_ptr_leading_to_static_ptr = param_2;
    param_1->path_dst_ptr_to_static_ptr = param_4;
    param_1->number_to_static_ptr = 1;
    iVar2 = param_4;
  }
  else {
    if (param_1->dst_ptr_leading_to_static_ptr != param_2) {
      param_1->number_to_static_ptr = param_1->number_to_static_ptr + 1;
      goto LAB_140004b66;
    }
    iVar2 = param_1->path_dst_ptr_to_static_ptr;
    if (param_1->path_dst_ptr_to_static_ptr == 2) {
      param_1->path_dst_ptr_to_static_ptr = param_4;
      iVar2 = param_4;
    }
  }
  if (iVar2 != 1) {
    return;
  }
  if (param_1->number_of_dst_type != 1) {
    return;
  }
LAB_140004b66:
  param_1->search_done = true;
  return;
}

