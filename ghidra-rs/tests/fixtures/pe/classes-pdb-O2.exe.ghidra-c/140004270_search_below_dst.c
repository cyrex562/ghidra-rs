
void __thiscall
__cxxabiv1::__vmi_class_type_info::search_below_dst
          (__vmi_class_type_info *this,__dynamic_cast_info *param_1,void *param_2,int param_3,
          bool param_4)

{
  uint uVar1;
  uint uVar2;
  __class_type_info *p_Var3;
  bool bVar4;
  int iVar5;
  char *_Str2;
  __vmi_class_type_info *p_Var6;
  longlong lVar7;
  bool bVar8;
  char *_Str1;
  __base_class_type_info *p_Var9;
  
  p_Var6 = (__vmi_class_type_info *)param_1->static_type;
  if (param_4) {
    if (this == p_Var6) {
LAB_1400043cc:
      if ((param_2 == param_1->static_ptr) && (param_1->path_dynamic_ptr_to_static_ptr != 1)) {
        param_1->path_dynamic_ptr_to_static_ptr = param_3;
      }
      return;
    }
    _Str1 = (char *)this->_padding_;
    iVar5 = strcmp(_Str1,(char *)p_Var6->_padding_);
    if (iVar5 == 0) goto LAB_1400043cc;
    if (this == (__vmi_class_type_info *)param_1->dst_type) goto LAB_1400043e9;
    _Str2 = (char *)((__vmi_class_type_info *)param_1->dst_type)->_padding_;
  }
  else {
    _Str1 = (char *)this->_padding_;
    if ((_Str1 == (char *)p_Var6->_padding_) ||
       (iVar5 = strcmp(_Str1,(char *)p_Var6->_padding_), iVar5 == 0)) goto LAB_1400043cc;
    _Str2 = *(char **)&param_1->dst_type->field_0x8;
    if (_Str1 == _Str2) goto LAB_1400043e9;
  }
  iVar5 = strcmp(_Str1,_Str2);
  if (iVar5 != 0) {
    uVar1 = this->__base_count;
    uVar2 = this->__base_info[0].__offset_flags;
    lVar7 = (longlong)((int)uVar2 >> 8);
    if ((uVar2 & 1) != 0) {
      lVar7 = *(longlong *)(*(longlong *)param_2 + lVar7);
    }
    p_Var3 = this->__base_info[0].__base_type;
    iVar5 = 2;
    if ((uVar2 & 2) != 0) {
      iVar5 = param_3;
    }
    (**(code **)(*(longlong *)p_Var3 + 0x30))
              (p_Var3,param_1,lVar7 + (longlong)param_2,iVar5,param_4);
    if (uVar1 < 2) {
      return;
    }
    p_Var9 = this->__base_info + uVar1;
    p_Var6 = this + 1;
    if (((this->__flags & 2) != 0) || (param_1->number_to_static_ptr == 1)) {
      do {
        if (param_1->search_done != false) {
          return;
        }
        uVar1 = (uint)p_Var6->_padding_;
        lVar7 = (longlong)((int)uVar1 >> 8);
        if ((uVar1 & 1) != 0) {
          lVar7 = *(longlong *)(*(longlong *)param_2 + lVar7);
        }
        iVar5 = param_3;
        if ((uVar1 & 2) == 0) {
          iVar5 = 2;
        }
        (**(code **)(*(longlong *)p_Var6->_padding_ + 0x30))
                  ((longlong *)p_Var6->_padding_,param_1,lVar7 + (longlong)param_2,iVar5,param_4);
        p_Var6 = (__vmi_class_type_info *)&p_Var6->__flags;
      } while (p_Var6 < p_Var9);
      return;
    }
    if ((this->__flags & 1) == 0) {
      while( true ) {
        if (param_1->search_done != false) {
          return;
        }
        if (param_1->number_to_static_ptr == 1) break;
        uVar1 = (uint)p_Var6->_padding_;
        lVar7 = (longlong)((int)uVar1 >> 8);
        if ((uVar1 & 1) != 0) {
          lVar7 = *(longlong *)(*(longlong *)param_2 + lVar7);
        }
        iVar5 = param_3;
        if ((uVar1 & 2) == 0) {
          iVar5 = 2;
        }
        (**(code **)(*(longlong *)p_Var6->_padding_ + 0x30))
                  ((longlong *)p_Var6->_padding_,param_1,lVar7 + (longlong)param_2,iVar5,param_4);
        p_Var6 = (__vmi_class_type_info *)&p_Var6->__flags;
        if (p_Var9 <= p_Var6) {
          return;
        }
      }
      return;
    }
    while( true ) {
      if (param_1->search_done != false) {
        return;
      }
      if ((param_1->number_to_static_ptr == 1) && (param_1->path_dst_ptr_to_static_ptr == 1)) break;
      uVar1 = (uint)p_Var6->_padding_;
      lVar7 = (longlong)((int)uVar1 >> 8);
      if ((uVar1 & 1) != 0) {
        lVar7 = *(longlong *)(*(longlong *)param_2 + lVar7);
      }
      iVar5 = param_3;
      if ((uVar1 & 2) == 0) {
        iVar5 = 2;
      }
      (**(code **)(*(longlong *)p_Var6->_padding_ + 0x30))
                ((longlong *)p_Var6->_padding_,param_1,lVar7 + (longlong)param_2,iVar5,param_4);
      p_Var6 = (__vmi_class_type_info *)&p_Var6->__flags;
      if (p_Var9 <= p_Var6) {
        return;
      }
    }
    return;
  }
LAB_1400043e9:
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
    uVar1 = this->__base_count;
    if ((ulonglong)uVar1 == 0) {
      param_1->is_dst_type_derived_from_static_type = 4;
    }
    else {
      p_Var9 = this->__base_info;
      bVar8 = false;
      bVar4 = false;
      do {
        param_1->found_our_static_ptr = false;
        param_1->found_any_static_type = false;
        uVar2 = p_Var9->__offset_flags;
        lVar7 = (longlong)((int)uVar2 >> 8);
        if ((uVar2 & 1) != 0) {
          lVar7 = *(longlong *)(*(longlong *)param_2 + lVar7);
        }
        (**(code **)(*(longlong *)p_Var9->__base_type + 0x28))
                  (p_Var9->__base_type,param_1,param_2,lVar7 + (longlong)param_2,
                   ((uVar2 & 2) == 0) + '\x01',param_4);
        if (param_1->search_done != false) break;
        if (param_1->found_any_static_type == true) {
          if (param_1->found_our_static_ptr == true) {
            if (param_1->path_dst_ptr_to_static_ptr == 1) {
LAB_1400044c4:
              param_1->is_dst_type_derived_from_static_type = 3;
              return;
            }
            bVar8 = true;
            bVar4 = true;
            if ((this->__flags & 2) == 0) goto LAB_1400044c4;
          }
          else {
            bVar8 = true;
            if ((this->__flags & 1) == 0) goto LAB_1400044da;
          }
        }
        p_Var9 = p_Var9 + 1;
      } while (p_Var9 < this->__base_info + uVar1);
      if (bVar8) {
LAB_1400044da:
        param_1->is_dst_type_derived_from_static_type = 3;
      }
      else {
        param_1->is_dst_type_derived_from_static_type = 4;
      }
      if (bVar4) {
        return;
      }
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

