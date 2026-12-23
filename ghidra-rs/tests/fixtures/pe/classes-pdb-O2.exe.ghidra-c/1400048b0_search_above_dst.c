
void __thiscall
__cxxabiv1::__vmi_class_type_info::search_above_dst
          (__vmi_class_type_info *this,__dynamic_cast_info *param_1,void *param_2,void *param_3,
          int param_4,bool param_5)

{
  bool bVar1;
  bool bVar2;
  uint uVar3;
  uint uVar4;
  __class_type_info *p_Var5;
  byte bVar6;
  int iVar7;
  byte bVar8;
  char *_Str1;
  char *_Str2;
  __vmi_class_type_info *p_Var9;
  longlong lVar10;
  byte bVar11;
  byte bVar12;
  
  p_Var9 = (__vmi_class_type_info *)param_1->static_type;
  if (param_5) {
    if (this != p_Var9) {
      _Str1 = (char *)this->_padding_;
      _Str2 = (char *)p_Var9->_padding_;
LAB_140004900:
      iVar7 = strcmp(_Str1,_Str2);
      if (iVar7 != 0) {
        bVar1 = param_1->found_our_static_ptr;
        bVar2 = param_1->found_any_static_type;
        uVar3 = this->__base_count;
        param_1->found_our_static_ptr = false;
        param_1->found_any_static_type = false;
        uVar4 = this->__base_info[0].__offset_flags;
        lVar10 = (longlong)((int)uVar4 >> 8);
        if ((uVar4 & 1) != 0) {
          lVar10 = *(longlong *)(*(longlong *)param_3 + lVar10);
        }
        p_Var5 = this->__base_info[0].__base_type;
        iVar7 = param_4;
        if ((uVar4 & 2) == 0) {
          iVar7 = 2;
        }
        (**(code **)(*(longlong *)p_Var5 + 0x28))
                  (p_Var5,param_1,param_2,lVar10 + (longlong)param_3,iVar7,param_5);
        bVar8 = param_1->found_our_static_ptr;
        bVar6 = param_1->found_any_static_type;
        bVar12 = bVar1 | bVar8;
        bVar11 = bVar2 | bVar6;
        if (1 < uVar3) {
          p_Var9 = this + 1;
          do {
            if (param_1->search_done != false) break;
            if (bVar8 == 1) {
              if (param_1->path_dst_ptr_to_static_ptr == 1) break;
              bVar8 = (byte)this->__flags & 2;
joined_r0x000140004a09:
              if (bVar8 == 0) break;
            }
            else if (bVar6 == 1) {
              bVar8 = (byte)this->__flags & 1;
              goto joined_r0x000140004a09;
            }
            param_1->found_our_static_ptr = false;
            param_1->found_any_static_type = false;
            uVar4 = (uint)p_Var9->_padding_;
            lVar10 = (longlong)((int)uVar4 >> 8);
            if ((uVar4 & 1) != 0) {
              lVar10 = *(longlong *)(*(longlong *)param_3 + lVar10);
            }
            iVar7 = param_4;
            if ((uVar4 & 2) == 0) {
              iVar7 = 2;
            }
            (**(code **)(*(longlong *)p_Var9->_padding_ + 0x28))
                      ((longlong *)p_Var9->_padding_,param_1,param_2,lVar10 + (longlong)param_3,
                       iVar7,param_5);
            bVar8 = param_1->found_our_static_ptr;
            bVar6 = param_1->found_any_static_type;
            bVar12 = bVar12 | bVar8;
            bVar11 = bVar11 | bVar6;
            p_Var9 = (__vmi_class_type_info *)&p_Var9->__flags;
          } while (p_Var9 < this->__base_info + uVar3);
        }
        param_1->found_our_static_ptr = (bool)bVar12;
        param_1->found_any_static_type = (bool)bVar11;
        return;
      }
    }
  }
  else {
    _Str1 = (char *)this->_padding_;
    _Str2 = (char *)p_Var9->_padding_;
    if (_Str1 != _Str2) goto LAB_140004900;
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
    iVar7 = param_4;
  }
  else {
    if (param_1->dst_ptr_leading_to_static_ptr != param_2) {
      param_1->number_to_static_ptr = param_1->number_to_static_ptr + 1;
      goto LAB_140004a89;
    }
    iVar7 = param_1->path_dst_ptr_to_static_ptr;
    if (param_1->path_dst_ptr_to_static_ptr == 2) {
      param_1->path_dst_ptr_to_static_ptr = param_4;
      iVar7 = param_4;
    }
  }
  if (iVar7 != 1) {
    return;
  }
  if (param_1->number_of_dst_type != 1) {
    return;
  }
LAB_140004a89:
  param_1->search_done = true;
  return;
}

