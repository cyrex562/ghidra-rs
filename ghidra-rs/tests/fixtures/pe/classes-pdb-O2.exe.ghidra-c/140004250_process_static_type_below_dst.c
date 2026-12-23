
void __thiscall
__cxxabiv1::__class_type_info::process_static_type_below_dst
          (__class_type_info *this,__dynamic_cast_info *param_1,void *param_2,int param_3)

{
  if ((param_2 == param_1->static_ptr) && (param_1->path_dynamic_ptr_to_static_ptr != 1)) {
    param_1->path_dynamic_ptr_to_static_ptr = param_3;
    return;
  }
  return;
}

