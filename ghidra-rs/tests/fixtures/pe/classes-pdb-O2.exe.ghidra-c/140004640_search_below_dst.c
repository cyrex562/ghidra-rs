
void __thiscall
__cxxabiv1::__base_class_type_info::search_below_dst
          (__base_class_type_info *this,__dynamic_cast_info *param_1,void *param_2,int param_3,
          bool param_4)

{
  uint uVar1;
  longlong lVar2;
  
  uVar1 = this->__offset_flags;
  lVar2 = (longlong)((int)uVar1 >> 8);
  if ((uVar1 & 1) != 0) {
    lVar2 = *(longlong *)(*(longlong *)param_2 + lVar2);
  }
  if ((uVar1 & 2) == 0) {
    param_3 = 2;
  }
                    /* WARNING: Could not recover jumptable at 0x000140004675. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*(longlong *)this->__base_type + 0x30))
            (this->__base_type,param_1,(longlong)param_2 + lVar2,param_3);
  return;
}

