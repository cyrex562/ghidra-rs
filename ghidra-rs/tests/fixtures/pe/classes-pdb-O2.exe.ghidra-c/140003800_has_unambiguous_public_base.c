
void __thiscall
__cxxabiv1::__class_type_info::has_unambiguous_public_base
          (__class_type_info *this,__dynamic_cast_info *param_1,void *param_2,int param_3)

{
  char *_Str2;
  int iVar1;
  
  _Str2 = *(char **)&param_1->static_type->field_0x8;
  if ((*(char **)&this->field_0x8 != _Str2) &&
     (iVar1 = strcmp(*(char **)&this->field_0x8,_Str2), iVar1 != 0)) {
    return;
  }
  if (param_1->number_to_static_ptr == 0) {
    param_1->dst_ptr_leading_to_static_ptr = param_2;
    param_1->path_dst_ptr_to_static_ptr = param_3;
    param_1->dst_ptr_not_leading_to_static_ptr = param_1->vbase_cookie;
    param_1->number_to_static_ptr = 1;
  }
  else if ((param_1->dst_ptr_not_leading_to_static_ptr == param_1->vbase_cookie) &&
          (param_1->dst_ptr_leading_to_static_ptr == param_2)) {
    if (param_1->path_dst_ptr_to_static_ptr == 2) {
      param_1->path_dst_ptr_to_static_ptr = param_3;
    }
  }
  else {
    param_1->number_to_static_ptr = param_1->number_to_static_ptr + 1;
    param_1->path_dst_ptr_to_static_ptr = 2;
    param_1->search_done = true;
  }
  return;
}

