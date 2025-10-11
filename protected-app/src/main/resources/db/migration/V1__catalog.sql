CREATE TABLE customers (
    email varchar(254) PRIMARY KEY,
    display_name varchar(80) NOT NULL,
    password_hash varchar(72) NOT NULL
);
CREATE TABLE products (
    id bigint PRIMARY KEY,
    name varchar(120) NOT NULL,
    description varchar(255) NOT NULL,
    price numeric(10,2) NOT NULL
);
INSERT INTO products VALUES
    (1, 'Research Notebook', 'Lay-flat notebook for engineering notes.', 12.00),
    (2, 'USB-C Travel Hub', 'Four ports in an aluminum enclosure.', 42.50),
    (3, 'Network Cable Kit', 'Three individually marked Cat 6 cables.', 18.75),
    (4, 'Desk Stand', 'Adjustable stand for a laptop or tablet.', 34.00);
