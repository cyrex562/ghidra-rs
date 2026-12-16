
i128 * __negti2(i128 *__return_storage_ptr__,i128 *a)

{
  undefined4 in_register_00000020;
  longlong in_r5;
  longlong in_r6;
  
  return (i128 *)-((uint)(CONCAT44(in_register_00000020,a) != 0 ||
                         (ulonglong)-CONCAT44(in_register_00000020,a) <
                         (ulonglong)(in_r5 != 0 || (ulonglong)-in_r5 < (ulonglong)(in_r6 != 0))) +
                  (int)__return_storage_ptr__);
}

