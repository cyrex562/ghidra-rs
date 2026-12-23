
void __thiscall
__cxxabiv1::__base_class_type_info::has_unambiguous_public_base
          (__base_class_type_info *this,__dynamic_cast_info *param_1,void *param_2,int param_3)

{
  uint uVar1;
  longlong lVar2;
  
  uVar1 = this->__offset_flags;
  if (param_1->have_object == true) {
    lVar2 = (longlong)((int)uVar1 >> 8);
    if ((uVar1 & 1) != 0) {
      lVar2 = *(longlong *)(*(longlong *)param_2 + lVar2);
    }
  }
  else if ((uVar1 & 1) == 0) {
    lVar2 = (longlong)((int)uVar1 >> 8);
  }
  else {
    param_1->vbase_cookie = *(void **)&this->__base_type->field_0x8;
    lVar2 = 0;
    param_2 = (void *)0x0;
  }
  if ((uVar1 & 2) == 0) {
    param_3 = 2;
  }
                    /* WARNING: Could not recover jumptable at 0x0001400039a4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (**(code **)(*(longlong *)this->__base_type + 0x38))
            (this->__base_type,param_1,lVar2 + (longlong)param_2,param_3);
  return;
}

