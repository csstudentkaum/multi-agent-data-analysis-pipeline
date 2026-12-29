# Sample data

These files are original fixtures for local trials and tests.

- `orders.csv`, `customers.csv`, `products.xlsx`: related tables with `customer_id` / `product_id`
- `orders_dirty.csv`: whitespace, duplicates, and missing revenue
- `orders_schema_v2.csv`: schema drift against `orders.csv`
- `stores.csv` and `regions.csv`: ambiguous shared `name` values
- `notes_injection.csv`: instruction-like text that must be treated as data
- `employees_sensitive.csv`: columns that should be masked before optional AI use
- `malformed.csv`: broken CSV content
