
void __cdecl operator_delete(void *param_1,align_val_t param_2)

{
  _aligned_free(param_1);
  return;
}

