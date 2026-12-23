
void __thiscall
__cxxabiv1::__class_type_info::process_static_type_above_dst
          (__class_type_info *this,__dynamic_cast_info *param_1,void *param_2,void *param_3,
          int param_4)

{
  int iVar1;
  
  param_1->found_any_static_type = true;
  if (param_3 != param_1->static_ptr) {
    return;
  }
  param_1->found_our_static_ptr = true;
  if (param_1->dst_ptr_leading_to_static_ptr == (void *)0x0) {
    param_1->dst_ptr_leading_to_static_ptr = param_2;
    param_1->path_dst_ptr_to_static_ptr = param_4;
    param_1->number_to_static_ptr = 1;
    if (param_4 != 1) {
      return;
    }
    if (param_1->number_of_dst_type != 1) {
      return;
    }
  }
  else if (param_1->dst_ptr_leading_to_static_ptr == param_2) {
    iVar1 = param_1->path_dst_ptr_to_static_ptr;
    if (param_1->path_dst_ptr_to_static_ptr == 2) {
      param_1->path_dst_ptr_to_static_ptr = param_4;
      iVar1 = param_4;
    }
    if (iVar1 != 1 || param_1->number_of_dst_type != 1) {
      return;
    }
  }
  else {
    param_1->number_to_static_ptr = param_1->number_to_static_ptr + 1;
  }
  param_1->search_done = true;
  return;
}

