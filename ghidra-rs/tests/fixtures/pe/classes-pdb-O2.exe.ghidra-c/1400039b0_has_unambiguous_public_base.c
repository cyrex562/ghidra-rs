
void __thiscall
__cxxabiv1::__vmi_class_type_info::has_unambiguous_public_base
          (__vmi_class_type_info *this,__dynamic_cast_info *param_1,void *param_2,int param_3)

{
  uint uVar1;
  uint uVar2;
  char *_Str2;
  __class_type_info *p_Var3;
  int iVar4;
  void *pvVar5;
  longlong lVar6;
  uint *puVar7;
  bool bVar8;
  
  _Str2 = *(char **)&param_1->static_type->field_0x8;
  if (((char *)this->_padding_ == _Str2) ||
     (iVar4 = strcmp((char *)this->_padding_,_Str2), iVar4 == 0)) {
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
  }
  else {
    uVar1 = this->__base_count;
    uVar2 = this->__base_info[0].__offset_flags;
    pvVar5 = param_2;
    if (param_1->have_object == true) {
      lVar6 = (longlong)((int)uVar2 >> 8);
      if ((uVar2 & 1) != 0) {
        lVar6 = *(longlong *)(*(longlong *)param_2 + lVar6);
      }
    }
    else if ((uVar2 & 1) == 0) {
      lVar6 = (longlong)((int)uVar2 >> 8);
    }
    else {
      param_1->vbase_cookie = *(void **)&(this->__base_info[0].__base_type)->field_0x8;
      lVar6 = 0;
      pvVar5 = (void *)0x0;
    }
    p_Var3 = this->__base_info[0].__base_type;
    iVar4 = param_3;
    if ((uVar2 & 2) == 0) {
      iVar4 = 2;
    }
    (**(code **)(*(longlong *)p_Var3 + 0x38))(p_Var3,param_1,lVar6 + (longlong)pvVar5,iVar4);
    if (1 < uVar1) {
      puVar7 = &this[1].__flags;
      do {
        uVar2 = (uint)*(longlong *)(puVar7 + -2);
        pvVar5 = param_2;
        if (param_1->have_object == true) {
          lVar6 = (longlong)((int)uVar2 >> 8);
          if ((uVar2 & 1) != 0) {
            lVar6 = *(longlong *)(*(longlong *)param_2 + lVar6);
          }
        }
        else if ((uVar2 & 1) == 0) {
          lVar6 = (longlong)((int)uVar2 >> 8);
        }
        else {
          param_1->vbase_cookie =
               *(void **)(((__vmi_class_type_info *)(puVar7 + -4))->_padding_ + 8);
          lVar6 = 0;
          pvVar5 = (void *)0x0;
        }
        iVar4 = param_3;
        if ((uVar2 & 2) == 0) {
          iVar4 = 2;
        }
        (**(code **)(*(longlong *)((__vmi_class_type_info *)(puVar7 + -4))->_padding_ + 0x38))
                  ((longlong *)((__vmi_class_type_info *)(puVar7 + -4))->_padding_,param_1,
                   lVar6 + (longlong)pvVar5,iVar4);
      } while ((param_1->search_done == false) &&
              (bVar8 = puVar7 < this->__base_info + uVar1, puVar7 = puVar7 + 4, bVar8));
    }
  }
  return;
}

