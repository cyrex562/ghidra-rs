
/* WARNING: Removing unreachable block (ram,0x0040543d) */
/* WARNING: Restarted to delay deadcode elimination for space: stack */
/* void std::vector<int, std::allocator<int> >::_M_realloc_append<int>(int&&) */

void __thiscall
std::vector<int,std::allocator<int>>::_M_realloc_append<int>
          (vector<int,std::allocator<int>> *this,int *param_1)

{
  int *piVar1;
  allocator *paVar2;
  long lVar3;
  long in_FS_OFFSET;
  long local_d0;
  ulong local_c8;
  int *local_c0;
  int *local_b8;
  long local_b0;
  int *local_a8;
  int *local_a0;
  vector<int,std::allocator<int>> *local_98;
  int *local_90;
  int *local_88;
  int *local_80;
  int *local_78;
  int *local_70;
  vector<int,std::allocator<int>> *local_68;
  int *local_60;
  int *local_58;
  int *local_50;
  long *local_48;
  int **local_40;
  int *local_38;
  long local_30;
  long local_20;
  
  local_20 = *(long *)(in_FS_OFFSET + 0x28);
  local_c8 = _M_check_len(this,1,"vector::_M_realloc_append");
  local_c0 = *(int **)this;
  local_b8 = *(int **)(this + 8);
  local_38 = (int *)begin(this);
  local_d0 = end(this);
  local_48 = &local_d0;
  local_40 = &local_38;
  local_b0 = local_d0 - (long)local_38 >> 2;
  local_a8 = (int *)_Vector_base<int,std::allocator<int>>::_M_allocate
                              ((_Vector_base<int,std::allocator<int>> *)this,local_c8);
  local_a0 = local_a8;
  _Guard_alloc::_Guard_alloc((_Guard_alloc *)&local_38,local_a8,local_c8,(_Vector_base *)this);
  local_90 = local_a8 + local_b0;
  local_98 = this;
  local_88 = param_1;
  local_80 = param_1;
  local_78 = local_90;
  local_70 = param_1;
  local_68 = this;
  local_58 = local_90;
  local_50 = param_1;
  piVar1 = operator_new(4,local_90);
  local_60 = local_70;
  *piVar1 = *local_70;
  paVar2 = (allocator *)
           _Vector_base<int,std::allocator<int>>::_M_get_Tp_allocator
                     ((_Vector_base<int,std::allocator<int>> *)this);
  lVar3 = _S_relocate(local_c0,local_b8,local_a8,paVar2);
  local_a0 = (int *)(lVar3 + 4);
  local_38 = local_c0;
  local_30 = *(long *)(this + 0x10) - (long)local_c0 >> 2;
  _Guard_alloc::~_Guard_alloc((_Guard_alloc *)&local_38);
  *(int **)this = local_a8;
  *(int **)(this + 8) = local_a0;
  *(int **)(this + 0x10) = local_a8 + local_c8;
  if (local_20 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

